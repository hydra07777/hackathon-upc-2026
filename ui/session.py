"""Moteur de session pour l'interface.

Streamlit relance tout le script a chaque interaction : il faut donc garder
l'etat de la simulation dans `st.session_state`. Ce module encapsule tout ce
qui est partage entre les ecrans : le monde, les agents, l'executeur, le
graphe, et l'historique de la session.

La logique de simulation reste dans `sentinelle/` ; ce fichier ne fait que
l'orchestrer pour l'affichage.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from sentinelle.agents.base import ReadOnlyWorldView
from sentinelle.agents.registry import AgentRegistry
from sentinelle.attacker import STEP_DELAYS_S, ScriptedAttacker
from sentinelle.bus import ZoneGateway
from sentinelle.config import ConfigStore
from sentinelle.executor import ActionExecutor
from sentinelle.llm import LLMGateway
from sentinelle.orchestrator.graph import SentinelleGraph
from sentinelle.sim import SimulatedWorld

# Les 5 etapes de l'attaque, avec l'etape du graphique qui correspond.
ATTACK_STEPS = [
    {"key": "compromission", "label": "Compromission du poste", "short": "Poste infecte"},
    {"key": "reconnaissance", "label": "Reconnaissance de l'annuaire", "short": "Reconnaissance"},
    {"key": "escalade", "label": "Escalade de privileges", "short": "Escalade AD"},
    {"key": "lateral", "label": "Mouvement lateral vers l'application", "short": "Lateral"},
    {"key": "destruction", "label": "Destruction de l'application", "short": "Destruction"},
]

PHASE_LABELS = {
    "NORMAL": "Normal",
    "ATTACK": "Attaque en cours",
    "CONTAINED": "Confiné",
    "PLANNED": "Plan établi",
    "ROTATED": "Secrets tournés",
    "SNAPSHOT_CHOSEN": "Snapshot choisi",
    "RECOVERING": "Restauration",
    "FAILED_OVER": "Basculé sur la réplique",
    "CAUGHT_UP": "Rattrapage fait",
    "VERIFIED": "Vérifié",
    "HARDENED": "Durci",
    "REPLAYED": "Attaque rejouée",
    "REPORTED": "Rapport produit",
}


@dataclass
class RunRecord:
    """Une execution complete, pour le comparatif A/B."""

    label: str
    security_version: str
    blocked_at_step: int | None
    accounts_left: int
    corrupted: int
    total_balance: float
    score_max: float
    actions_executed: int
    failover: bool
    reasoning: list[dict] = field(default_factory=list)
    executed: list[dict] = field(default_factory=list)
    blocked: list[dict] = field(default_factory=list)
    llm_calls: list[dict] = field(default_factory=list)
    report: str = ""
    score_history: list[dict] = field(default_factory=list)


class Session:
    """Toute la simulation d'une session d'interface."""

    def __init__(self, data_dir=None, llm_enabled: bool = True):
        self.store = ConfigStore()
        self.world = SimulatedWorld(data_dir=data_dir) if data_dir else SimulatedWorld()
        self.world.reset()
        self.llm = LLMGateway(enabled=llm_enabled)
        self.attacker = ScriptedAttacker()
        self.view = ReadOnlyWorldView(self.world)

        self.attack_step = 0            # nombre d'etapes d'attaque deja jouees
        self.reasoning: list[dict] = []
        self.executed: list[dict] = []
        self.blocked: list[dict] = []
        self.llm_calls: list[dict] = []
        self.score_history: list[dict] = []
        self.signals: list[dict] = []
        self.pending_approval: dict | None = None
        self.report: str = ""
        self.phase: str = "NORMAL"
        self.runs: list[RunRecord] = []
        self.log: list[str] = []

        self._rebuild_stack()

    # ------------------------------------------------------------------
    # Pile d'execution
    # ------------------------------------------------------------------

    def _rebuild_stack(self) -> None:
        """Reconstruit registre, executeur et graphe avec la configuration courante."""
        self.registry = AgentRegistry(self.store.current, self.llm)
        self.gateway = ZoneGateway()
        self.executor = ActionExecutor(self.world, self.registry, self.gateway)
        self.graph = SentinelleGraph(
            self.world, self.store, self.registry, self.executor, self.gateway, self.llm
        )
        self.thread = f"ui-{id(self)}"

    # ------------------------------------------------------------------
    # Reinitialisation
    # ------------------------------------------------------------------

    def reset_world(self, keep_config: bool = True) -> None:
        """Remet le monde a l'etat propre. La configuration est conservee
        si `keep_config`, sinon retour a v1."""
        self.world.reset()
        self.attacker.reset()
        if not keep_config:
            self.store.reset()
        self._rebuild_stack()

        self.attack_step = 0
        self.reasoning.clear()
        self.executed.clear()
        self.blocked.clear()
        self.llm_calls.clear()
        self.score_history.clear()
        self.signals.clear()
        self.pending_approval = None
        self.report = ""
        self.phase = "NORMAL"
        self.log.clear()

        self.world.take_snapshot("SNAP-INITIAL")
        self.world.clock.advance(120)
        self.world.take_snapshot("SNAP-AVANT-ATTAQUE")
        self.log.append("Monde remis a l'etat propre. 2 snapshots sains disponibles.")

    # ------------------------------------------------------------------
    # Une etape d'attaque
    # ------------------------------------------------------------------

    def play_attack_step(self) -> dict:
        """Joue l'etape d'attaque suivante et fait tourner Sentinelle dessus."""
        if self.attack_step >= len(ATTACK_STEPS):
            return {"error": "toutes les etapes ont ete jouees"}
        if self.pending_approval:
            return {"error": "une approbation est en attente"}

        i = self.attack_step
        if i > 0:
            self.world.clock.advance(STEP_DELAYS_S[i])

        w, a = self.world, self.attacker
        fns = [
            lambda: a.compromise_endpoint(w.clock, w.workstation, w.emit),
            lambda: a.enumerate_directory(w.clock, w.workstation, w.directory, w.emit),
            lambda: a.escalate_privileges(w.clock, w.directory, w.emit),
            lambda: a.lateral_to_app(w.clock, w.workstation, w.directory, w.emit),
            lambda: a.destroy_app(w.clock, w.app, w.emit, directory=w.directory),
        ]
        result = fns[i]()
        self.attack_step += 1
        self.log.append(f"ETAPE {result.step} [{w.clock.fmt()}] {result.name} - {result.detail}")

        # La perception est faite par le graphe, pas ici : sinon les evenements
        # seraient consommes deux fois et les signaux ne s'accumuleraient pas
        # dans la fenetre de correlation.
        state = self.graph.run_until_interrupt(self.thread)
        self._absorb(state)

        return {
            "step": result.step,
            "name": result.name,
            "detail": result.detail,
            "new_signals": state.get("signals", []),
            "score": state.get("score", 0),
            "decision": state.get("decision", "surveillance"),
        }

    def _absorb(self, state: dict) -> None:
        """Recupere l'etat du graphe dans la session."""
        self.reasoning = state.get("reasoning", self.reasoning)
        self.executed = state.get("executed", self.executed)
        self.blocked = state.get("blocked", self.blocked)
        self.llm_calls = state.get("llm_calls", self.llm_calls)
        self.phase = state.get("phase", self.phase)
        if state.get("report"):
            self.report = state["report"]

        # Les signaux s'accumulent d'un cycle a l'autre : c'est ce qui permet
        # a la correlation de faire monter le score.
        for s in state.get("signals", []):
            if s not in self.signals:
                self.signals.append(s)

        score_value = state.get("score")
        if score_value is not None:
            self.score_history.append({
                "ts": self.world.clock.now(),
                "label": self.world.clock.fmt(),
                "score": score_value,
                "decision": state.get("decision", ""),
                "step": self.attack_step,
            })

        pending = self.graph.pending_interrupt(self.thread)
        self.pending_approval = pending if pending else None

    # ------------------------------------------------------------------
    # Approbation humaine
    # ------------------------------------------------------------------

    def approve(self, approved: bool) -> None:
        if not self.pending_approval:
            return
        kind = self.pending_approval.get("kind", "?")
        self.log.append(
            f"APPROBATION {kind} : {'APPROUVE' if approved else 'REFUSE'}"
        )
        state = self.graph.resume(self.thread, approved=approved)
        self._absorb(state)

    # ------------------------------------------------------------------
    # Rejeu et enregistrement
    # ------------------------------------------------------------------

    def record_run(self, label: str) -> RunRecord:
        """Enregistre l'execution courante pour le comparatif A/B."""
        blocked_at = None
        for idx, h in enumerate(self.score_history, start=1):
            if h["decision"] in ("reversible", "irreversible"):
                blocked_at = h["step"]
                break

        rec = RunRecord(
            label=label,
            security_version=self.store.current.version,
            blocked_at_step=blocked_at,
            accounts_left=self.world.app.account_count(),
            corrupted=self.world.app.corrupted_count(),
            total_balance=round(self.world.app.total_balance(), 2),
            score_max=max((h["score"] for h in self.score_history), default=0.0),
            actions_executed=len(self.executed),
            failover=self.world.app.traffic_target() == "replica",
            reasoning=copy.deepcopy(self.reasoning),
            executed=copy.deepcopy(self.executed),
            blocked=copy.deepcopy(self.blocked),
            llm_calls=copy.deepcopy(self.llm_calls),
            report=self.report,
            score_history=copy.deepcopy(self.score_history),
        )
        self.runs.append(rec)
        return rec

    def run_full_attack(self, max_steps: int = 5) -> None:
        """Joue toutes les etapes d'attaque, en approuvant automatiquement.

        Sert au rejeu : on veut voir jusqu'ou l'attaque va, pas etre bloque
        par une boite de dialogue.
        """
        for _ in range(max_steps):
            if self.attack_step >= len(ATTACK_STEPS):
                break
            self.play_attack_step()
            guard = 0
            while self.pending_approval and guard < 6:
                self.approve(True)
                guard += 1

    # ------------------------------------------------------------------
    # Acces pour l'affichage
    # ------------------------------------------------------------------

    def state_snapshot(self) -> dict:
        cfg = self.store.current
        active_rules = [
            f"{rid}: {r.get('action')}"
            for rid, r in cfg.rules.items()
            if r.get("action") != "surveillance"
        ]
        return self.world.state_snapshot(
            phase=self.phase,
            risk_score=self.score_history[-1]["score"] if self.score_history else 0.0,
            security_version=cfg.version,
            active_rules=active_rules,
            snapshot_in_use=(self.executor.chosen_snapshot or {}).get("id"),
        )

    def agent_activity(self) -> list[dict]:
        """Par agent : decisions, executions, blocages. C'est ce qui montre
        qu'un agent a reellement fait quelque chose."""
        rows: dict[str, dict] = {}
        for a in self.registry.all():
            rows[a.agent_id] = {
                "agent": a.agent_id,
                "zone": a.zone,
                "description": a.description,
                "signaux": 0,
                "decisions": 0,
                "executees": 0,
                "bloquees": 0,
                "en_attente": 0,
                "regles": list(a.rules),
                "actions": sorted((a.actions or {}).keys()),
            }
        for s in self.signals:
            if s["agent"] in rows:
                rows[s["agent"]]["signaux"] += 1
        for r in self.executed + self.blocked:
            if r["agent"] in rows:
                rows[r["agent"]]["decisions"] += 1
                if r["status"] == "EXECUTED":
                    rows[r["agent"]]["executees"] += 1
                else:
                    rows[r["agent"]]["bloquees"] += 1
        for r in self._pending_requests():
            if r["agent"] in rows:
                rows[r["agent"]]["en_attente"] += 1
        return [rows[k] for k in sorted(rows)]

    def _pending_requests(self) -> list[dict]:
        """Demandes en attente d'approbation, pour l'affichage."""
        if not self.pending_approval:
            return []
        return [{"agent": "reprise", "action": self.pending_approval.get("kind", "?")}]

    def agents_alive(self) -> dict[str, bool]:
        return {a.agent_id: True for a in self.registry.all()}

    def llm_status(self) -> list[dict]:
        return self.llm.status()
