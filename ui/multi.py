"""Moteur multi-incidents : plusieurs simulations concurrentes sur UN seul monde.

C'est le changement qui rend la demonstration credible. Jusqu'ici, une seule
attaque pouvait tourner a la fois, et le monde etait reinitialise entre deux
essais. Dans la realite, une banque ne reinitialise rien : un incident arrive
pendant qu'un autre est encore en cours de traitement.

Trois proprietes :

1. **Un seul monde, plusieurs incidents.** Le monde n'est jamais reinitialise
   quand on lance une simulation. Son etat est partage : c'est ce qui produit
   les interactions entre incidents.

2. **Les actions sont idempotentes.** Si le reseau a deja isole le poste de
   `jdupont` pour l'incident A, l'incident B qui redemande la meme chose
   obtient `ALREADY_SATISFIED` : aucune ecriture, une trace explicite. C'est
   le comportement attendu d'un systeme de securite qui ne doit pas
   re-appliquer ce qui est deja fait.

3. **Chaque incident a son fil.** Chaque incident a son propre `thread_id`
   LangGraph et son propre etat de raisonnement. Deux incidents qui tournent
   en meme temps ne se melangent pas.

En revanche, le score de correlation reste global au monde : deux incidents
qui touchent le meme acteur se correlent, ce qui est voulu.
"""

from __future__ import annotations

import uuid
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

# Scenarios disponibles. Le premier est le cas principal documente.
# Les suivants permettent de lancer un SECOND incident pendant que le
# premier est encore en cours.
SCENARIOS: dict[str, dict[str, Any]] = {
    "compromission_poste": {
        "label": "Poste infecte -> escalade AD -> destruction de l'app",
        "description": "Le cas principal : jdupont est infecte, monte en privileges, "
                       "atteint l'application et la detruit.",
        "actor": "jdupont",
        "target": "app_primary",
        "steps": [
            ("Compromission du poste", "compromise_endpoint"),
            ("Reconnaissance de l'annuaire", "enumerate_directory"),
            ("Escalade de privileges", "escalate_privileges"),
            ("Mouvement lateral vers l'application", "lateral_to_app"),
            ("Destruction de l'application", "destroy_app"),
        ],
    },
    "deuxieme_compte": {
        "label": "Second poste infecte (mbernard) pendant l'incident",
        "description": "Un second poste est infecte alors que le premier incident "
                       "est encore en cours. Montre qu'un agent qui a deja agit "
                       "ne reapplique pas, et que les actions sont idempotentes.",
        "actor": "mbernard",
        "host": "PC-MBERNARD",
        "target": "app_primary",
        "steps": [
            ("Compromission du second poste", "compromise_endpoint"),
            ("Reconnaissance de l'annuaire", "enumerate_directory"),
            ("Escalade de privileges", "escalate_privileges"),
            ("Mouvement lateral vers l'application", "lateral_to_app"),
        ],
    },
    "acces_appat": {
        "label": "Usage du compte appat (honeytoken)",
        "description": "L'attaquant utilise le compte admin de secours que personne "
                       "n'utilise jamais. Toute authentification avec lui doit "
                       "faire monter le score au maximum.",
        "actor": "admin_backup",
        "host": "PC-INCONNU",
        "target": "app_primary",
        "steps": [
            ("Reconnaissance de l'annuaire", "enumerate_directory"),
            ("Connexion avec le compte appat", "honeytoken_login"),
        ],
    },
    "trafic_normal": {
        "label": "Trafic legitime (temoin, aucune alerte attendue)",
        "description": "Des transactions normales. Sert de temoin : un systeme "
                       "qui alerte sur du trafic legitime est inutilisable.",
        "actor": None,
        "target": "app_primary",
        "steps": [
            ("Transactions normales", "normal_traffic"),
        ],
    },
}

STEP_LABELS = {s[1]: s[0] for sc in SCENARIOS.values() for s in sc["steps"]}


@dataclass
class Incident:
    """Un incident en cours, avec son propre fil de raisonnement."""

    id: str
    scenario: str
    label: str
    actor: str | None
    thread_id: str
    step: int = 0
    status: str = "IDLE"          # IDLE | RUNNING | WAITING_APPROVAL | DONE
    reasoning: list[dict] = field(default_factory=list)
    executed: list[dict] = field(default_factory=list)
    blocked: list[dict] = field(default_factory=list)
    no_effect: list[dict] = field(default_factory=list)
    llm_calls: list[dict] = field(default_factory=list)
    score_history: list[dict] = field(default_factory=list)
    signals: list[dict] = field(default_factory=list)
    pending_approval: dict | None = None
    report: str = ""
    created_at: float = 0.0
    attacker: ScriptedAttacker | None = None

    @property
    def total_steps(self) -> int:
        return len(SCENARIOS[self.scenario]["steps"])

    @property
    def is_finished(self) -> bool:
        return self.step >= self.total_steps

    def progress(self) -> float:
        return self.step / max(1, self.total_steps)


class MultiIncidentSession:
    """Gere plusieurs incidents concurrents sur un monde unique."""

    def __init__(self, data_dir=None, llm_enabled: bool = True):
        self.store = ConfigStore()
        self.world = SimulatedWorld(data_dir=data_dir) if data_dir else SimulatedWorld()
        self.world.reset()
        self.llm = LLMGateway(enabled=llm_enabled)
        self.view = ReadOnlyWorldView(self.world)
        self.incidents: dict[str, Incident] = {}
        self.order: list[str] = []          # ordre de creation
        self.timeline: list[dict] = []      # journal global, tous incidents
        self.agents_busy: dict[str, str] = {}   # agent -> incident en cours

        self._build_stack()
        self._seed_world()

    # ------------------------------------------------------------------
    # Pile partagee
    # ------------------------------------------------------------------

    def _build_stack(self) -> None:
        self.registry = AgentRegistry(self.store.current, self.llm)
        self.gateway = ZoneGateway()
        self.executor = ActionExecutor(self.world, self.registry, self.gateway)
        self.graph = SentinelleGraph(
            self.world, self.store, self.registry, self.executor, self.gateway, self.llm
        )

    def _seed_world(self) -> None:
        self.world.take_snapshot("SNAP-INITIAL")
        self.world.clock.advance(120)
        self.world.take_snapshot("SNAP-AVANT-ATTAQUE")
        self.log("Monde initialise : 40 comptes, 2 snapshots sains.")

    def log(self, text: str, incident_id: str | None = None, kind: str = "info") -> None:
        self.timeline.append({
            "ts": self.world.clock.now(),
            "label": self.world.clock.fmt(),
            "text": text,
            "incident": incident_id,
            "kind": kind,
        })

    # ------------------------------------------------------------------
    # Creation d'un incident
    # ------------------------------------------------------------------

    def new_incident(self, scenario: str) -> Incident:
        """Lance un nouvel incident SANS reinitialiser le monde.

        C'est la difference avec l'ancien mode : un second incident peut
        demarrer pendant que le premier est en cours, et il trouve le monde
        dans l'etat ou le premier l'a laisse.
        """
        if scenario not in SCENARIOS:
            raise ValueError(f"scenario inconnu : {scenario}")

        spec = SCENARIOS[scenario]
        inc_id = f"INC-{len(self.order) + 1:02d}"
        attacker = ScriptedAttacker()
        attacker.target(spec["actor"] or "jdupont", spec.get("host", "PC-JDUPONT"))

        inc = Incident(
            id=inc_id,
            scenario=scenario,
            label=spec["label"],
            actor=spec["actor"],
            thread_id=f"thread-{inc_id}-{uuid.uuid4().hex[:6]}",
            created_at=self.world.clock.now(),
            attacker=attacker,
            status="RUNNING",
        )
        self.incidents[inc_id] = inc
        self.order.append(inc_id)
        self.log(f"{inc_id} ouvert : {spec['label']}", inc_id, "incident")
        return inc

    # ------------------------------------------------------------------
    # Avancement d'un incident
    # ------------------------------------------------------------------

    def play_step(self, incident_id: str) -> dict:
        """Joue l'etape suivante de l'incident donne."""
        inc = self.incidents[incident_id]
        if inc.is_finished:
            return {"error": "incident termine"}
        if inc.pending_approval:
            return {"error": "approbation en attente"}

        spec = SCENARIOS[inc.scenario]
        step_name, step_fn = spec["steps"][inc.step]
        if inc.step > 0:
            self.world.clock.advance(STEP_DELAYS_S[min(inc.step, len(STEP_DELAYS_S) - 1)])

        result = self._run_attack_step(inc, step_fn)
        inc.step += 1

        self.log(f"{inc.id} etape {inc.step}/{inc.total_steps} : {step_name} — {result}",
                 inc.id, "step")

        # Le graphe traite cet incident sur son propre fil.
        self._mark_agents_busy(inc, "sense")
        self.graph.reset_cycle_for(inc.thread_id)
        state = self.graph.run_until_interrupt(inc.thread_id)
        self._absorb(inc, state)
        self._mark_agents_busy(inc, None)

        inc.status = "WAITING_APPROVAL" if inc.pending_approval else (
            "DONE" if inc.is_finished else "RUNNING"
        )
        return {
            "step": inc.step,
            "name": step_name,
            "detail": result,
            "score": state.get("score", 0),
            "decision": state.get("decision", "surveillance"),
        }

    def _run_attack_step(self, inc: Incident, step_fn: str) -> str:
        """Execute une etape d'attaque sur le monde."""
        w, a = self.world, inc.attacker

        if step_fn == "compromise_endpoint":
            return a.compromise_endpoint(w.clock, w.workstation, w.emit).detail
        if step_fn == "enumerate_directory":
            return a.enumerate_directory(w.clock, w.workstation, w.directory, w.emit).detail
        if step_fn == "escalate_privileges":
            return a.escalate_privileges(w.clock, w.directory, w.emit).detail
        if step_fn == "lateral_to_app":
            return a.lateral_to_app(w.clock, w.workstation, w.directory, w.emit).detail
        if step_fn == "destroy_app":
            return a.destroy_app(w.clock, w.app, w.emit, directory=w.directory).detail
        if step_fn == "honeytoken_login":
            return self._honeytoken_login(inc)
        if step_fn == "normal_traffic":
            w.simulate_normal_traffic(n=6)
            return "6 transactions legitimes"
        raise ValueError(f"etape inconnue : {step_fn}")

    def _honeytoken_login(self, inc: Incident) -> str:
        """L'attaquant utilise le compte appat : toujours anormal."""
        w = self.world
        ts = w.clock.now()
        session_id = f"sess-{w.tx_counter:08d}"
        w.directory.open_session(session_id, inc.actor, ts)
        w.emit(ts, "auth_to_app", "app_primary", inc.actor, {
            "session": session_id,
            "privileged": True,
            "from_host": "PC-INCONNU",
            "honeytoken": True,
        })
        return f"connexion avec le compte appat {inc.actor} ({session_id})"

    def _mark_agents_busy(self, inc: Incident, phase: str | None) -> None:
        for agent in self.registry.all():
            if phase:
                self.agents_busy[agent.agent_id] = inc.id
            elif self.agents_busy.get(agent.agent_id) == inc.id:
                self.agents_busy[agent.agent_id] = None

    # ------------------------------------------------------------------
    # Absorption de l'etat du graphe
    # ------------------------------------------------------------------

    def _absorb(self, inc: Incident, state: dict) -> None:
        """Recupere l'etat du graphe dans la session.

        Les enregistrements sont repartis par STATUT, pas par la liste ou le
        graphe les a mis : `ALREADY_SATISFIED` est un troisieme resultat, ni
        une execution ni un blocage.
        """
        inc.reasoning = state.get("reasoning", inc.reasoning)

        records = list(state.get("executed", [])) + list(state.get("blocked", []))
        seen_ids = {r["id"] for r in inc.executed + inc.blocked + inc.no_effect}
        for r in [x for x in records if x["id"] not in seen_ids]:
            status = r.get("status")
            if status == "ALREADY_SATISFIED":
                inc.no_effect.append(r)
            elif status == "EXECUTED":
                inc.executed.append(r)
            else:
                inc.blocked.append(r)

        inc.llm_calls = state.get("llm_calls", inc.llm_calls)
        if state.get("report"):
            inc.report = state["report"]

        for s in state.get("signals", []):
            if s not in inc.signals:
                inc.signals.append(s)

        score_value = state.get("score")
        if score_value is not None:
            inc.score_history.append({
                "ts": self.world.clock.now(),
                "label": self.world.clock.fmt(),
                "score": score_value,
                "decision": state.get("decision", ""),
                "step": inc.step,
            })

        pending = self.graph.pending_interrupt(inc.thread_id)
        inc.pending_approval = pending if pending else None

    # ------------------------------------------------------------------
    # Approbation
    # ------------------------------------------------------------------

    def approve(self, incident_id: str, approved: bool) -> None:
        inc = self.incidents[incident_id]
        if not inc.pending_approval:
            return
        kind = inc.pending_approval.get("kind", "?")
        self.log(
            f"{inc.id} approbation {kind} : {'APPROUVE' if approved else 'REFUSE'}",
            inc.id, "approval",
        )
        state = self.graph.resume(inc.thread_id, approved=approved)
        self._absorb(inc, state)
        inc.status = "WAITING_APPROVAL" if inc.pending_approval else (
            "DONE" if inc.is_finished else "RUNNING"
        )

    # ------------------------------------------------------------------
    # Reinitialisation
    # ------------------------------------------------------------------

    def reset_world(self, keep_config: bool = True) -> None:
        """Remet le monde a neuf. A utiliser explicitement, jamais automatiquement."""
        self.world.reset()
        if not keep_config:
            self.store.reset()
        self._build_stack()
        self.incidents.clear()
        self.order.clear()
        self.timeline.clear()
        self.agents_busy.clear()
        self._seed_world()
        self.log("Monde remis a neuf (tous les incidents ont ete effaces).")

    # ------------------------------------------------------------------
    # Acces pour l'affichage
    # ------------------------------------------------------------------

    def state_snapshot(self) -> dict:
        cfg = self.store.current
        active_rules = [f"{rid}: {r.get('action')}"
                        for rid, r in cfg.rules.items() if r.get("action") != "surveillance"]
        latest = max((h["score"] for i in self.incidents.values() for h in i.score_history),
                     default=0.0)
        return self.world.state_snapshot(
            phase=self.phase(),
            risk_score=latest,
            security_version=cfg.version,
            active_rules=active_rules,
            snapshot_in_use=(self.executor.chosen_snapshot or {}).get("id"),
        )

    def phase(self) -> str:
        if any(i.status == "WAITING_APPROVAL" for i in self.incidents.values()):
            return "WAITING_APPROVAL"
        if any(i.status == "RUNNING" for i in self.incidents.values()):
            return "ATTACK"
        if self.incidents:
            return "CONTAINED"
        return "NORMAL"

    def agent_activity(self) -> list[dict]:
        """Par agent : signaux, decisions, executions, actions sans effet."""
        rows: dict[str, dict] = {}
        for a in self.registry.all():
            rows[a.agent_id] = {
                "agent": a.agent_id, "zone": a.zone, "description": a.description,
                "signaux": 0, "decisions": 0, "executees": 0,
                "sans_effet": 0, "bloquees": 0, "en_attente": 0,
                "incident": self.agents_busy.get(a.agent_id),
                "regles": list(a.rules), "actions": sorted((a.actions or {}).keys()),
            }
        for inc in self.incidents.values():
            for s in inc.signals:
                if s["agent"] in rows:
                    rows[s["agent"]]["signaux"] += 1
            for r in inc.executed:
                if r["agent"] in rows:
                    rows[r["agent"]]["decisions"] += 1
                    rows[r["agent"]]["executees"] += 1
            for r in inc.no_effect:
                if r["agent"] in rows:
                    rows[r["agent"]]["decisions"] += 1
                    rows[r["agent"]]["sans_effet"] += 1
            for r in inc.blocked:
                if r["agent"] in rows:
                    rows[r["agent"]]["decisions"] += 1
                    rows[r["agent"]]["bloquees"] += 1
            if inc.pending_approval and "reprise" in rows:
                rows["reprise"]["en_attente"] = 1
        return [rows[k] for k in sorted(rows)]

    def handled_cases(self) -> dict[str, list[dict]]:
        """Ce que chaque agent a deja fait : la memoire des cas traites."""
        return self.executor.state_journal.handled_cases()

    def no_effect_actions(self) -> list[dict]:
        """Toutes les actions qui n'ont rien change, tous incidents confondus."""
        out = []
        for inc in self.incidents.values():
            for r in inc.no_effect:
                out.append({**r, "incident": inc.id})
        return out

    def agents_alive(self) -> dict[str, bool]:
        return {a.agent_id: True for a in self.registry.all()}

    def llm_status(self) -> list[dict]:
        return self.llm.status()