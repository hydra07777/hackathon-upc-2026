"""Comparatif avec / sans agents.

Le but : montrer ce que les agents changent, chiffres a l'appui, sans
argumenter. On fait tourner la MEME attaque dans deux mondes identiques :

- **SANS Sentinelle** : le monde subit. Aucune detection, aucune action,
  aucune reprise. On regarde l'etat a T+30 min, puis au matin.
- **AVEC Sentinelle** : les agents detectent, contiennent, restaurant,
  basculent.

La difference n'est pas une affirmation : elle est mesuree.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sentinelle.agents.registry import AgentRegistry
from sentinelle.attacker import STEP_DELAYS_S, ScriptedAttacker
from sentinelle.bus import ZoneGateway
from sentinelle.executor import ActionExecutor
from sentinelle.orchestrator.graph import SentinelleGraph
from sentinelle.sim import SimulatedWorld

# Hypotheses du cas chiffre (fictives, a ne pas confondre avec le simulateur).
COST_PER_HOUR_DOWN = 6000.0        # cout d'indisponibilite
TX_PER_MINUTE = 30
COST_PER_LOST_TX = 8.0
NO_AGENT_DISCOVERY_H = 6.0         # decouverte au matin, sans Sentinelle
NO_AGENT_RESTORE_H = 5.0           # restauration depuis la sauvegarde de nuit
NO_AGENT_DATA_LOSS_H = 2.0         # perte depuis la derniere sauvegarde
NO_AGENT_REMEDIATION = 40000.0     # perimetre large
WITH_AGENT_REMEDIATION = 12000.0   # 1 poste, 1 compte


@dataclass
class Outcome:
    """Resultat mesure d'une execution."""

    label: str
    with_agents: bool

    # -- mesure dans le simulateur --
    accounts_left: int
    corrupted: int
    total_balance: float
    detections: int = 0
    actions_executed: int = 0
    actions_no_effect: int = 0
    failover: bool = False
    restored: bool = False
    score_max: float = 0.0
    time_to_detect: float | None = None
    time_to_contain: float | None = None
    time_to_restore: float | None = None

    # -- ce que le service rend reellement --
    served_accounts: int = 0
    served_balance: float = 0.0

    # -- consequences chiffrees (hypotheses) --
    downtime_hours: float = 0.0
    lost_transactions: int = 0
    cost_downtime: float = 0.0
    cost_transactions: float = 0.0
    cost_remediation: float = 0.0

    # -- trace --
    events: list[dict] = field(default_factory=list)
    alerts: list[dict] = field(default_factory=list)

    @property
    def total_cost(self) -> float:
        return self.cost_downtime + self.cost_transactions + self.cost_remediation

    def to_row(self) -> dict[str, Any]:
        return {
            "": self.label,
            "Détections": self.detections,
            "Actions": self.actions_executed,
            "Service rendu": f"{self.served_accounts or self.accounts_left} / 40 comptes",
            "Bascule": "oui" if self.failover else "non",
            "Indisponibilité": f"{self.downtime_hours:.2f} h",
            "Transactions perdues": self.lost_transactions,
            "Coût total": f"{self.total_cost:,.0f} $",
        }


def run_without_agents(world: SimulatedWorld, seed: int = 20261218) -> Outcome:
    """L'attaque tourne, personne ne regarde.

    Aucune detection, aucune action. L'application est detruite et le reste.
    On mesure l'etat final et on applique les hypotheses du cas chiffre.
    """
    world.reset()
    attacker = ScriptedAttacker(seed=seed)
    world.take_snapshot("SNAP-INITIAL")
    world.clock.advance(120)
    world.take_snapshot("SNAP-AVANT-ATTAQUE")

    events: list[dict] = []
    fns = [
        lambda: attacker.compromise_endpoint(world.clock, world.workstation, world.emit),
        lambda: attacker.enumerate_directory(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.escalate_privileges(world.clock, world.directory, world.emit),
        lambda: attacker.lateral_to_app(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.destroy_app(world.clock, world.app, world.emit,
                                     directory=world.directory),
    ]
    for i, fn in enumerate(fns):
        if i > 0:
            world.clock.advance(STEP_DELAYS_S[i])
        res = fn()
        events.append({
            "ts": world.clock.now(),
            "label": world.clock.fmt(),
            "step": res.step,
            "name": res.name,
            "detail": res.detail,
        })
    world.drain_events()

    out = Outcome(
        label="SANS Sentinelle",
        with_agents=False,
        accounts_left=world.app.account_count(),
        corrupted=world.app.corrupted_count(),
        total_balance=round(world.app.total_balance(), 2),
        events=events,
    )
    # Aucun service rendu : la base detruite reste detruite.
    out.served_accounts = out.accounts_left
    out.served_balance = out.total_balance

    # Consequences : decouverte au matin, restauration lente, perte de 2 h.
    out.downtime_hours = NO_AGENT_DISCOVERY_H + NO_AGENT_RESTORE_H
    out.lost_transactions = int(NO_AGENT_DATA_LOSS_H * 60 * TX_PER_MINUTE)
    out.cost_downtime = out.downtime_hours * COST_PER_HOUR_DOWN
    out.cost_transactions = out.lost_transactions * COST_PER_LOST_TX
    out.cost_remediation = NO_AGENT_REMEDIATION
    return out


def run_with_agents(world: SimulatedWorld, store, llm, seed: int = 20261218) -> Outcome:
    """La meme attaque, avec les agents actifs."""
    world.reset()
    attacker = ScriptedAttacker(seed=seed)
    registry = AgentRegistry(store.current, llm)
    gateway = ZoneGateway()
    executor = ActionExecutor(world, registry, gateway)
    graph = SentinelleGraph(world, store, registry, executor, gateway, llm)

    world.take_snapshot("SNAP-INITIAL")
    world.clock.advance(120)
    world.take_snapshot("SNAP-AVANT-ATTAQUE")

    events: list[dict] = []
    signals: list[dict] = []
    records: list[dict] = []
    t_attack_start = world.clock.now()
    t_detect = t_contain = t_restore = None

    # Un signal n'est pas une detection : on mesure le moment ou le systeme
    # a CHANGE D'ETAT (premiere mesure reversible), pas le premier signal.
    t_first_signal = None

    fns = [
        lambda: attacker.compromise_endpoint(world.clock, world.workstation, world.emit),
        lambda: attacker.enumerate_directory(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.escalate_privileges(world.clock, world.directory, world.emit),
        lambda: attacker.lateral_to_app(world.clock, world.workstation, world.directory, world.emit),
        lambda: attacker.destroy_app(world.clock, world.app, world.emit,
                                     directory=world.directory),
    ]

    for i, fn in enumerate(fns):
        if i > 0:
            world.clock.advance(STEP_DELAYS_S[i])
        res = fn()
        events.append({
            "ts": world.clock.now(),
            "label": world.clock.fmt(),
            "step": res.step,
            "name": res.name,
            "detail": res.detail,
        })

        graph.reset_cycle_for("cmp")
        state = graph.run_until_interrupt("cmp")
        g = 0
        while graph.pending_interrupt("cmp") and g < 6:
            state = graph.resume("cmp", approved=True)
            g += 1

        for s in state.get("signals", []):
            if s not in signals:
                signals.append(s)
                if t_first_signal is None:
                    t_first_signal = world.clock.now() - t_attack_start

        for r in list(state.get("executed", [])) + list(state.get("blocked", [])):
            if r not in records:
                records.append(r)

        if t_detect is None and state.get("decision") in ("reversible", "irreversible"):
            t_detect = world.clock.now() - t_attack_start
        if t_contain is None and world.app.service() == "READONLY":
            t_contain = world.clock.now() - t_attack_start
        if t_restore is None and world.app.traffic_target() == "replica":
            t_restore = world.clock.now() - t_attack_start

    executed = [r for r in records if r.get("status") == "EXECUTED"]
    no_effect = [r for r in records if r.get("status") == "ALREADY_SATISFIED"]

    out = Outcome(
        label="AVEC Sentinelle",
        with_agents=True,
        accounts_left=world.app.account_count(),
        corrupted=world.app.corrupted_count(),
        total_balance=round(world.app.total_balance(), 2),
        detections=len(signals),
        actions_executed=len(executed),
        actions_no_effect=len(no_effect),
        failover=world.app.traffic_target() == "replica",
        restored=executor.chosen_snapshot is not None,
        score_max=max((h.get("score", 0) for h in state.get("score_history", [])),
                      default=state.get("score", 0.0)),
        time_to_detect=t_detect,
        time_to_contain=t_contain,
        time_to_restore=t_restore,
        events=events,
    )

    # Ce qui compte n'est pas l'etat de la base PRIMAIRE (detruite) mais celui
    # du SERVICE rendu : la replique a ete restauree depuis un snapshot sain.
    out.served_accounts = world.replica.account_count()
    out.served_balance = round(world.replica.total_balance(), 2)

    # Consequences : RTO de 10 min, RPO de 5 min (hypotheses du cas).
    rto_h = 10 / 60
    rpo_min = 5
    out.downtime_hours = rto_h
    out.lost_transactions = int(rpo_min * TX_PER_MINUTE)
    out.cost_downtime = rto_h * COST_PER_HOUR_DOWN
    out.cost_transactions = out.lost_transactions * COST_PER_LOST_TX
    out.cost_remediation = WITH_AGENT_REMEDIATION
    return out


def compare(world_a: SimulatedWorld, world_b: SimulatedWorld, store, llm) -> dict[str, Any]:
    """Lance les deux executions et calcule l'ecart."""
    without = run_without_agents(world_a)
    with_agents = run_with_agents(world_b, store, llm)

    avoided = without.total_cost - with_agents.total_cost
    pct = (avoided / without.total_cost * 100) if without.total_cost else 0.0

    return {
        "without": without,
        "with": with_agents,
        "rows": [without.to_row(), with_agents.to_row()],
        "cost_avoided": avoided,
        "cost_avoided_pct": pct,
        "accounts_saved": with_agents.accounts_left - without.accounts_left,
        "balance_saved": with_agents.total_balance - without.total_balance,
    }
