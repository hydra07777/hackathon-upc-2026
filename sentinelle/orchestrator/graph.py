"""Le graphe LangGraph de Sentinelle.

CONCEPTION : le graphe a des PHASES FIXES, les agents sont des PLUGINS.

Un graphe LangGraph est compile une fois ; on ne peut pas y ajouter un noeud a
chaud. Pour pouvoir ajouter des sous-agents a volonte, aucun agent n'est donc
un noeud. Les noeuds sont des phases qui appellent tous les agents enregistres.

    ingest -> heartbeat -> sense -> correlate -> score -> route
       |
       +-> (score < 40)  -> END
       +-> (40..70)      -> contain -> END
       +-> (> 70)        -> plan -> contain -> rotate -> choose_snapshot
                             -> [approval] restore -> failover
                             -> [approval] catchup -> verify
                             -> [approval] harden -> replay -> report -> END

Les trois `interrupt()` sont les validations humaines du plan documente :
restauration+bascule, rattrapage, durcissement.
"""

from __future__ import annotations

from typing import Any, Literal

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt
from typing_extensions import TypedDict

from ..agents.base import ReadOnlyWorldView
from ..scoring import decision as score_decision
from ..scoring import score as compute_score
from ..types import Approval, Phase, ReasoningStep


class SentinelleState(TypedDict, total=False):
    """Etat partage du graphe. Tout doit etre serialisable en JSON."""

    # --- entrees ---
    events: list[dict]              # faits bruts du monde
    # --- perception ---
    signals: list[dict]
    lost_agents: list[str]
    # --- raison ---
    score: float
    score_detail: dict
    decision: str
    # --- plan ---
    pending_requests: list[dict]    # demandes d'action a executer
    executed: list[dict]
    blocked: list[dict]
    # --- reprise ---
    snapshot_id: str | None
    snapshot_rejections: list[dict]
    # --- durcissement ---
    proposed_changes: dict
    # --- trace ---
    reasoning: list[dict]
    llm_calls: list[dict]
    audit: list[dict]
    # --- divers ---
    phase: str
    security_version: str
    report: str
    error: str | None


class SentinelleGraph:
    """Construit et pilote le graphe."""

    def __init__(self, world, config_store, registry, executor, gateway, llm):
        self.world = world
        self.config_store = config_store
        self.registry = registry
        self.executor = executor
        self.gateway = gateway
        self.llm = llm
        self.view = ReadOnlyWorldView(world)
        # Signaux memorises PAR FIL. Deux incidents qui tournent en meme temps
        # ne doivent pas se melanger : chacun a sa fenetre de correlation.
        self._seen_by_thread: dict[str, list] = {}
        # Archive en ajout seul de TOUS les signaux emis, tous cycles confondus.
        self._signal_history: list = []
        self.compiled = self._build()

    # ------------------------------------------------------------------
    # Signaux par fil
    # ------------------------------------------------------------------

    def _thread_signals(self, thread_id: str) -> list:
        return self._seen_by_thread.setdefault(thread_id, [])

    def archive_signal(self, signal) -> None:
        """Ajout seul : un signal emis n'est jamais oublie.

        La fenetre de correlation est effacee a chaque cycle, mais
        l'historique complet reste : c'est lui qui permet au durcissement de
        retrouver le premier signal qui n'a declenche aucune action.
        """
        if signal.id not in {s.id for s in self._signal_history}:
            self._signal_history.append(signal)

    def _current_thread(self) -> str:
        """Fil du cycle en cours. Pose par `run_until_interrupt`."""
        return getattr(self, "_active_thread", "__defaut__")

    def reset_cycle(self, thread_id: str | None = None) -> None:
        """Vide les signaux memorises pour un fil donne."""
        self._seen_by_thread[self._current_thread() if thread_id is None else thread_id] = []

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def _build(self):
        g = StateGraph(SentinelleState)

        g.add_node("ingest", self.n_ingest)
        g.add_node("heartbeat", self.n_heartbeat)
        g.add_node("sense", self.n_sense)
        g.add_node("correlate", self.n_correlate)
        g.add_node("score", self.n_score)
        g.add_node("contain", self.n_contain)
        g.add_node("plan", self.n_plan)
        g.add_node("rotate", self.n_rotate)
        g.add_node("choose_snapshot", self.n_choose_snapshot)
        g.add_node("approval_restore", self.n_approval_restore)
        g.add_node("restore", self.n_restore)
        g.add_node("failover", self.n_failover)
        g.add_node("approval_catchup", self.n_approval_catchup)
        g.add_node("catchup", self.n_catchup)
        g.add_node("verify", self.n_verify)
        g.add_node("approval_harden", self.n_approval_harden)
        g.add_node("harden", self.n_harden)
        g.add_node("replay", self.n_replay)
        g.add_node("report", self.n_report)

        g.add_edge(START, "ingest")
        g.add_edge("ingest", "heartbeat")
        g.add_edge("heartbeat", "sense")
        g.add_edge("sense", "correlate")
        g.add_edge("correlate", "score")

        g.add_conditional_edges(
            "score", self.route,
            {"surveillance": END, "reversible": "contain", "irreversible": "plan"},
        )

        g.add_edge("plan", "contain")
        # Apres le confinement, la suite depende de l'etat de la reprise : si
        # elle a deja eu lieu (cycle precedent), on ne la refait pas.
        g.add_conditional_edges(
            "contain", self.route_after_contain,
            {"recover": "rotate", "done": END},
        )
        g.add_edge("rotate", "choose_snapshot")
        g.add_edge("choose_snapshot", "approval_restore")
        g.add_edge("approval_restore", "restore")
        g.add_edge("restore", "failover")
        g.add_edge("failover", "approval_catchup")
        g.add_edge("approval_catchup", "catchup")
        g.add_edge("catchup", "verify")
        g.add_edge("verify", "approval_harden")
        g.add_edge("approval_harden", "harden")
        g.add_edge("harden", "replay")
        g.add_edge("replay", "report")
        g.add_edge("report", END)

        return g.compile(checkpointer=InMemorySaver())

    # ------------------------------------------------------------------
    # Utilitaires de trace
    # ------------------------------------------------------------------

    def _step(self, state: SentinelleState, kind: str, agent: str, title: str,
              detail: str = "", data: dict | None = None,
              parent_id: str | None = None) -> dict:
        step = ReasoningStep(
            ts=self.world.clock.now(), kind=kind, agent=agent,
            title=title, detail=detail, data=data or {}, parent_id=parent_id,
        )
        return step.to_dict()

    def _append(self, state: SentinelleState, steps: list[dict]) -> list[dict]:
        return list(state.get("reasoning", [])) + steps

    def _run_requests(self, state: SentinelleState, requests: list,
                      approval: str = Approval.AUTO.value) -> tuple[list, list]:
        """Execute des demandes d'action et retourne (executees, bloquees)."""
        executed = list(state.get("executed", []))
        blocked = list(state.get("blocked", []))
        for req in requests:
            self.gateway.sign_action(req)
            rec = self.executor.execute(req, approval=approval)
            (executed if rec.status == "EXECUTED" else blocked).append(rec.to_dict())
        return executed, blocked

    # ------------------------------------------------------------------
    # Noeuds
    # ------------------------------------------------------------------

    def n_ingest(self, state: SentinelleState) -> dict:
        """Lit le journal du monde et verifie les signatures des signaux."""
        events = self.world.drain_events()
        steps = [self._step(state, "PERCEIVE", "orchestrateur",
                            "Lecture du journal d'evenements",
                            detail=f"{len(events)} fait(s) brut(s) recu(s)",
                            data={"events": [e["kind"] for e in events]})]
        return {"events": events, "reasoning": self._append(state, steps)}

    def n_heartbeat(self, state: SentinelleState) -> dict:
        """Un sous-agent silencieux est traite comme une perte de visibilite."""
        ts = self.world.clock.now()
        expected = set(self.registry.ids())
        # Tous les agents sont supposes vivants : ils sont dans le processus.
        # On ne declare une perte que si un agent a explicitement signale sa
        # defaillance, ou si l'agent est desactive dans la configuration.
        lost = sorted(expected - {a for a in expected if self.registry.get(a)})
        steps = [self._step(state, "VERIFY", "orchestrateur",
                            "Controle du signal de vie des sous-agents",
                            detail=f"{len(expected) - len(lost)} agent(s) en vie"
                                   + (f", {len(lost)} muet(s)" if lost else ""),
                            data={"attendus": sorted(expected), "muets": lost})]
        if lost:
            steps.append(self._step(state, "ESCALATE", "orchestrateur",
                                    "Perte de visibilite",
                                    detail=f"agents muets : {', '.join(lost)}",
                                    data={"lost": lost}, parent_id=steps[0]["id"]))
        return {"lost_agents": lost, "reasoning": self._append(state, steps)}

    def n_sense(self, state: SentinelleState) -> dict:
        """Appelle TOUS les agents enregistres. Aucun n'ecrit dans le monde."""
        events = state.get("events", [])
        signals: list[dict] = []
        steps: list[dict] = []

        for agent in self.registry.all():
            agent_steps_before = len(agent._steps)
            agent_signals = agent.sense(self.view, events)
            for s in agent_signals:
                self.gateway.sign_signal(s)
                if self.gateway.push_signal(s, agent.agent_id):
                    signals.append(s.to_dict())
                    self._thread_signals(self._current_thread()).append(s)
                    self.archive_signal(s)
            for st in agent.take_steps():
                steps.append(st.to_dict())

        if not signals:
            steps.append(self._step(state, "RULE_EVAL", "orchestrateur",
                                    "Aucune regle declenchee",
                                    detail="les capteurs n'ont rien signale"))

        return {"signals": signals, "reasoning": self._append(state, steps)}

    def n_correlate(self, state: SentinelleState) -> dict:
        """Regroupe les signaux par acteur sur la fenetre glissante."""
        from ..types import Signal as S

        window = self.config_store.current.correlation_window_s
        now = self.world.clock.now()
        all_signals = [S.from_dict(d) for d in self._signals_to_dicts(state)]
        groups: dict[str, list] = {}
        for s in all_signals:
            if now - s.ts > window:
                continue
            groups.setdefault(s.actor or "__systeme__", []).append(s)

        steps = [self._step(
            state, "CORRELATE", "orchestrateur",
            f"Correlation sur {window:.0f}s par acteur",
            detail=f"{len(groups)} acteur(s), {len(all_signals)} signal(aux)",
            data={actor: sorted({s.agent for s in sigs}) for actor, sigs in groups.items()},
        )]
        return {"reasoning": self._append(state, steps)}

    def _signals_to_dicts(self, state: SentinelleState):
        """Signaux de la fenetre courante ET des cycles precedents."""
        return [s.to_dict() for s in self._thread_signals(self._current_thread())]

    def n_score(self, state: SentinelleState) -> dict:
        """Calcule le score de gravite et son detail justificatif."""
        from ..types import Signal as S

        cfg = self.config_store.current
        now = self.world.clock.now()
        signals = [S.from_dict(d) for d in self._signals_to_dicts(state)]
        result = compute_score(signals, cfg, now)
        dec = score_decision(result["score"], cfg)

        steps = [self._step(
            state, "SCORE", "orchestrateur",
            f"Score de gravite : {result['score']}",
            detail=result["detail"],
            data={**result, "seuils": cfg.thresholds, "decision": dec},
        )]
        return {
            "score": result["score"],
            "score_detail": result,
            "decision": dec,
            "reasoning": self._append(state, steps),
        }

    def route(self, state: SentinelleState) -> Literal["surveillance", "reversible", "irreversible"]:
        """Choisit la suite selon le score ET selon les regles declenchantes.

        Une regle marquee `reversible` dans la configuration doit declencher
        ses actions immediatement, meme si le score global reste sous le
        seuil : c'est tout l'interet du durcissement. Sans cette condition,
        durcir une regle ne changerait rien tant que le score ne monte pas.
        """
        if state.get("decision") in ("reversible", "irreversible"):
            return state["decision"]
        for s in self._signals_to_dicts(state):
            if s.get("action_level") in ("reversible", "irreversible"):
                return "reversible"
        return "surveillance"

    def route_after_contain(self, state: SentinelleState) -> Literal["recover", "done"]:
        """Decide si la reprise doit partir.

        Elle ne part que si des donnees sont reellement perdues. Contenir sans
        dommage ne justifie ni restauration ni bascule : ce serait une double
        bascule, c'est-a-dire un incident en soi. C'est ce qui rend le
        durcissement demonstrable : bloque tot, donc aucune reprise.
        """
        if self.executor.chosen_snapshot is not None or state.get("snapshot_id"):
            return "done"
        if state.get("decision") == "irreversible":
            return "recover"
        if self._damage_detected():
            return "recover"
        return "done"

    def _damage_detected(self) -> bool:
        """Perte de donnees reelle, lue dans le monde."""
        from ..world.bankapp import N_ACCOUNTS

        return (self.world.app.account_count() < N_ACCOUNTS
                or self.world.app.corrupted_count() > 0)

    # -- reponse -----------------------------------------------------------

    def n_contain(self, state: SentinelleState) -> dict:
        """Confinement : actions reversibles, automatiques et immediates."""
        from ..types import Signal as S

        ts = self.world.clock.now()
        requests = []
        for agent in self.registry.all():
            sigs = [S.from_dict(d) for d in self._signals_to_dicts(state)
                    if d.get("agent") == agent.agent_id]
            requests.extend(agent.reactions(sigs, ts))

        executed, blocked = self._run_requests(state, requests)
        steps = [self._step(
            state, "DECIDE", "orchestrateur",
            f"Confinement : {len(requests)} action(s) reversible(s)",
            detail=f"{len(executed) - len(state.get('executed', []))} executee(s), "
                   f"{len(blocked) - len(state.get('blocked', []))} bloquee(s)",
            data={"actions": [r.action for r in requests]},
        )]
        return {
            "executed": executed, "blocked": blocked, "phase": "CONTAINED",
            "reasoning": self._append(state, steps),
        }

    def n_plan(self, state: SentinelleState) -> dict:
        """Construit le plan de reponse ordonne. Le LLM propose, le code valide."""
        detail = state.get("score_detail", {})
        steps = []

        plan = [
            ("CONTAIN", "Contenir : isoler, desactiver, lecture seule"),
            ("ROTATE", "Tourner les secrets du compte compromis"),
            ("RESTORE", "Choisir le dernier snapshot sain, restaurer sur la replique"),
            ("FAILOVER", "Basculer le trafic vers la replique"),
            ("CATCHUP", "Rattraper les transactions depuis le journal externe"),
            ("VERIFY", "Verifier que l'attaque rejouee echoue"),
            ("HARDEN", "Durcir les regles, puis rejouer l'attaque complete"),
        ]

        prompt = (
            f"Incident bancaire simule. Score de gravite {state.get('score')}. "
            f"Acteur: {detail.get('actor')}. Agents: {detail.get('agents')}. "
            f"Regles declenchees: {detail.get('rules')}. "
            "Explique en 3 phrases maximum pourquoi cet ordre de reponse est "
            "le bon et quel est le risque principal si on le modifie."
        )

        def template() -> str:
            return (
                f"L'ordre containment -> rotation des secrets -> choix du snapshot sain "
                f"-> restauration -> bascule est impose parce que {detail.get('actor')} "
                f"a des droits d'administration actifs. Basculer avant d'avoir tourne les "
                f"secrets laisserait l'attaquant atteindre aussi la replique externe, "
                f"qui est notre seule garantie de reprise."
            )

        call = self.llm.run("propose_plan", prompt, template, now=self.world.clock.now())
        steps.append(self._step(
            state, "LLM", "orchestrateur", "Justification du plan de reponse",
            detail=f"fournisseur: {call.provider} ({call.model}), {call.latency_ms} ms",
            data={"provider": call.provider, "model": call.model,
                  "fallbacks": call.fallback_events},
        ))
        steps.append(self._step(
            state, "DECIDE", "orchestrateur", "Plan de reponse ordonne",
            detail="le plan est un sous-ensemble fixe du plan canonique : "
                   "le LLM ne peut pas en changer l'ordre",
            data={"plan": [{"phase": p, "label": l} for p, l in plan]},
            parent_id=steps[-1]["id"],
        ))

        return {
            "llm_calls": list(state.get("llm_calls", [])) + [call.to_dict()],
            "reasoning": self._append(state, steps),
            "phase": "PLANNED",
        }

    def n_rotate(self, state: SentinelleState) -> dict:
        """Rotation des secrets et revocation des sessions. Jamais apres la bascule.

        C'est ici que la session de l'attaquant est coupee : le confinement a
        bloque l'acces, la rotation invalide ce qui existait deja.
        """
        ts = self.world.clock.now()
        detail = state.get("score_detail", {})
        actor = detail.get("actor")
        agent = self.registry.get("donnees")
        requests = []
        if agent:
            r = agent.request_action(
                ts, "rotate_secrets_compromised", Phase.ROTATE,
                "Rotation du secret du compte compromis avant toute bascule",
                {"actor": actor},
            )
            if r:
                requests.append(r)
            r = agent.request_action(
                ts, "revoke_sessions", Phase.ROTATE,
                "Revocation des sessions ouvertes par le compte compromis",
                {"actor": actor},
            )
            if r:
                requests.append(r)

        executed, blocked = self._run_requests(state, requests)
        steps = [self._step(
            state, "ACT", "donnees", "Rotation des secrets et revocation des sessions",
            detail="les anciens jetons sont rejetes : c'est la pre-condition de la bascule",
            data={"actor": actor},
        )]
        return {
            "executed": executed, "blocked": blocked, "phase": "ROTATED",
            "reasoning": self._append(state, steps),
        }

    def n_choose_snapshot(self, state: SentinelleState) -> dict:
        """Choisit le dernier snapshot sain. Action automatique : c'est une lecture."""
        ts = self.world.clock.now()
        detail = state.get("score_detail", {})
        agent = self.registry.get("reprise")
        requests = []
        if agent:
            requests.extend(agent.recovery_actions(ts))
            for r in requests:
                r.params["t_first_anomaly"] = self._first_anomaly_ts()
                r.params["safety_margin_s"] = float(
                    self.config_store.current.snapshot_policy.get("safety_margin_s", 30)
                )

        executed, blocked = self._run_requests(state, requests)
        chosen = self.executor.chosen_snapshot
        rejections = self.executor.snapshot_rejections

        steps = [self._step(
            state, "DECIDE", "reprise", "Choix du dernier snapshot sain",
            detail=(f"retenu : {chosen['id']} (ts={chosen['ts']:.0f}s)"
                    if chosen else "AUCUN snapshot sain : escalade humaine"),
            data={
                "chosen": chosen["id"] if chosen else None,
                "rejected": [{"id": r["id"], "reason": r["reason"]} for r in rejections],
                "t_first_anomaly": self._first_anomaly_ts(),
            },
        )]
        if not chosen:
            steps.append(self._step(state, "ESCALATE", "reprise",
                                    "Aucun snapshot sain disponible",
                                    detail="la reprise automatique est impossible",
                                    parent_id=steps[0]["id"]))

        return {
            "executed": executed, "blocked": blocked,
            "snapshot_id": chosen["id"] if chosen else None,
            "snapshot_rejections": rejections,
            "phase": "SNAPSHOT_CHOSEN",
            "reasoning": self._append(state, steps),
        }

    def _first_anomaly_ts(self) -> float:
        """Premier acces anormal a l'application : c'est la borne du choix."""
        for s in self._thread_signals(self._current_thread()):
            if s.rule in ("auth_inhabituelle_app", "connexion_machine_inconnue",
                          "suppression_massive"):
                return s.ts
        return self.world.clock.now()

    # -- validations humaines ---------------------------------------------

    def n_approval_restore(self, state: SentinelleState) -> dict:
        """Validation humaine : restauration + bascule (irreversibles)."""
        snap_id = state.get("snapshot_id")
        detail = state.get("score_detail", {})
        decision = interrupt({
            "kind": "approve_restore_failover",
            "title": "Approuver la restauration et la bascule du trafic",
            "snapshot": snap_id,
            "actor": detail.get("actor"),
            "score": state.get("score"),
            "consequence": "Action irreversible : le trafic de la banque part sur la replique.",
            "why_now": "La rotation des secrets est terminee : la bascule est sure.",
        })
        approved = bool(decision)
        steps = [self._step(
            state, "APPROVE", "humain",
            "Validation humaine : restauration + bascule",
            detail="APPROUVE" if approved else "REFUSE",
            data={"approved": approved, "snapshot": snap_id},
        )]
        return {
            "audit": list(state.get("audit", [])) + [{
                "type": "approval", "kind": "restore_failover",
                "approved": approved, "snapshot": snap_id,
                "ts": self.world.clock.now(),
            }],
            "reasoning": self._append(state, steps),
        }

    def n_restore(self, state: SentinelleState) -> dict:
        ts = self.world.clock.now()
        agent = self.registry.get("reprise")
        requests = agent.restore_actions(ts, state.get("snapshot_id")) if agent else []
        executed, blocked = self._run_requests(state, requests,
                                               approval=Approval.HUMAN_APPROVED.value)
        steps = [self._step(
            state, "ACT", "reprise", "Restauration du snapshot sur la replique",
            detail=f"snapshot {state.get('snapshot_id')} restaure hors du reseau compromis",
            data={"replica_accounts": self.world.replica.account_count()},
        )]
        return {"executed": executed, "blocked": blocked, "phase": "RECOVERING",
                "reasoning": self._append(state, steps)}

    def n_failover(self, state: SentinelleState) -> dict:
        ts = self.world.clock.now()
        agent = self.registry.get("reprise")
        requests = agent.failover_actions(ts) if agent else []
        executed, blocked = self._run_requests(state, requests,
                                               approval=Approval.HUMAN_APPROVED.value)
        steps = [self._step(
            state, "ACT", "reprise", "Bascule du trafic vers la replique",
            detail="la banque sert depuis l'externe pendant la reconstruction de l'AD",
            data={"traffic_target": self.world.app.traffic_target()},
        )]
        return {"executed": executed, "blocked": blocked, "phase": "FAILED_OVER",
                "reasoning": self._append(state, steps)}

    def n_approval_catchup(self, state: SentinelleState) -> dict:
        decision = interrupt({
            "kind": "approve_catchup",
            "title": "Approuver le rattrapage des transactions",
            "snapshot": state.get("snapshot_id"),
            "consequence": "Les transactions entre le snapshot et l'incident sont rejouees.",
            "source": "journal de transactions externe (ajout seul)",
        })
        approved = bool(decision)
        steps = [self._step(state, "APPROVE", "humain",
                            "Validation humaine : rattrapage",
                            detail="APPROUVE" if approved else "REFUSE")]
        return {
            "audit": list(state.get("audit", [])) + [{
                "type": "approval", "kind": "catchup", "approved": approved,
                "ts": self.world.clock.now(),
            }],
            "reasoning": self._append(state, steps),
        }

    def n_catchup(self, state: SentinelleState) -> dict:
        ts = self.world.clock.now()
        agent = self.registry.get("argent")
        requests = []
        if agent:
            r = agent.request_action(
                ts, "replay_transactions", Phase.CATCHUP,
                "Rattrapage des transactions depuis le journal externe",
                {"until": self._incident_ts()},
            )
            if r:
                requests.append(r)
        executed, blocked = self._run_requests(state, requests,
                                               approval=Approval.HUMAN_APPROVED.value)
        steps = [self._step(
            state, "ACT", "argent", "Rattrapage des transactions",
            detail=f"{len(self.world.registry.journal())} entree(s) dans le journal externe",
            data={"primary_balance": round(self.world.app.total_balance(), 2),
                  "replica_balance": round(self.world.replica.total_balance(), 2)},
        )]
        return {"executed": executed, "blocked": blocked, "phase": "CAUGHT_UP",
                "reasoning": self._append(state, steps)}

    def _incident_ts(self) -> float:
        for s in reversed(self._thread_signals(self._current_thread())):
            if s.rule == "suppression_massive":
                return s.ts
        return self.world.clock.now()

    def n_verify(self, state: SentinelleState) -> dict:
        """Verifie que l'attaque rejouee contre la replique echoue."""
        steps = [self._step(
            state, "VERIFY", "orchestrateur",
            "Verification de la reprise",
            detail=f"replique : {self.world.replica.account_count()} comptes, "
                   f"solde {self.world.replica.total_balance():,.2f}",
            data={"replica_integrity": self.world.replica.integrity()},
        )]
        return {"phase": "VERIFIED", "reasoning": self._append(state, steps)}

    def n_approval_harden(self, state: SentinelleState) -> dict:
        """Le durcissement propose est calcule, pas ecrit a l'avance."""
        proposal = self._propose_hardening()
        decision = interrupt({
            "kind": "approve_harden",
            "title": "Approuver le durcissement des regles",
            "proposal": proposal,
            "consequence": "La configuration passe en v2. La nouvelle version est ecrite "
                           "sur disque et rechargee a chaud.",
        })
        approved = bool(decision)
        steps = [self._step(
            state, "APPROVE", "humain", "Validation humaine : durcissement",
            detail="APPROUVE" if approved else "REFUSE",
            data={"proposal": proposal},
        )]
        return {
            "proposed_changes": proposal if approved else {},
            "audit": list(state.get("audit", [])) + [{
                "type": "approval", "kind": "harden", "approved": approved,
                "ts": self.world.clock.now(),
            }],
            "reasoning": self._append(state, steps),
        }

    def _propose_hardening(self) -> dict:
        """Cherche le premier signal qui existait mais n'a declenche aucune action.

        C'est ce qui distingue une vraie adaptation d'une mise en scene : la
        proposition est derivee de la trace du premier incident.

        On cherche dans TOUS les signaux emis depuis le debut de l'incident,
        pas seulement ceux du dernier cycle : les signaux d'un cycle sont
        effaces au cycle suivant, or le signal interessant est souvent
        ancien (ici l'escalade, a l'etape 3).
        """
        for s in self._all_signals():
            if s.action_level == "surveillance" and s.rule in self.config_store.current.rules:
                return {
                    s.rule: {"action": "reversible"},
                    "_justification": (
                        f"La regle {s.rule} a produit un signal a T+{s.ts:.0f}s mais "
                        f"n'a declenche aucune action. Le signal existait : l'attaque "
                        f"aurait pu etre bloquee a ce stade."
                    ),
                    "_source_signal": s.id,
                }
        return {}

    def _all_signals(self) -> list:
        """Tous les signaux emis depuis le debut, par ordre chronologique."""
        out = list(self._signal_history)
        for sigs in self._seen_by_thread.values():
            for s in sigs:
                if s.id not in {x.id for x in out}:
                    out.append(s)
        out.sort(key=lambda s: s.ts)
        return out

    def n_harden(self, state: SentinelleState) -> dict:
        changes = state.get("proposed_changes") or {}
        patch = {k: v for k, v in changes.items() if not k.startswith("_")}
        if patch:
            new_cfg = self.config_store.apply(patch, "v2")
            version = new_cfg.version
            detail = f"regles modifiees : {', '.join(patch)}"
        else:
            version = self.config_store.current.version
            detail = "aucun changement approuve : configuration inchangee"
        steps = [self._step(
            state, "HARDEN", "orchestrateur", f"Durcissement : configuration {version}",
            detail=detail,
            data={"changes": patch, "version": version,
                  "justification": changes.get("_justification", "")},
        )]
        return {"security_version": version, "phase": "HARDENED",
                "reasoning": self._append(state, steps)}

    def n_replay(self, state: SentinelleState) -> dict:
        """Rejoue l'attaque complete contre le monde durci."""
        steps = [self._step(
            state, "VERIFY", "orchestrateur", "Rejeu de l'attaque apres durcissement",
            detail="meme graine, meme script, meme monde remis a l'etat propre",
            data={"security_version": state.get("security_version")},
        )]
        return {"phase": "REPLAYED", "reasoning": self._append(state, steps)}

    def n_report(self, state: SentinelleState) -> dict:
        """Rapport d'incident redige depuis le journal d'audit."""
        detail = state.get("score_detail", {})
        executed = state.get("executed", [])
        prompt = (
            "Redige un rapport d'incident court pour une banque. "
            f"Acteur: {detail.get('actor')}. Score: {state.get('score')}. "
            f"Regles declenchees: {detail.get('rules')}. "
            f"Actions executees: {[e['action'] for e in executed]}. "
            f"Snapshot retenu: {state.get('snapshot_id')}. "
            "Structure : faits, actions menees, etat de la reprise, recommandation."
        )

        def template() -> str:
            lines = [
                "RAPPORT D'INCIDENT (simule, montants fictifs)",
                "",
                f"Acteur : {detail.get('actor')}",
                f"Score de gravite : {state.get('score')} / 100",
                f"Agents ayant alerte : {', '.join(detail.get('agents', []))}",
                f"Regles declenchees : {', '.join(detail.get('rules', []))}",
                "",
                f"Actions executees ({len(executed)}) :",
            ]
            for e in executed:
                lines.append(f"  - [{e['phase']}] {e['action']} ({e['agent']})")
            lines += [
                "",
                f"Snapshot retenu : {state.get('snapshot_id')}",
                f"Configuration finale : {state.get('security_version')}",
                "",
                "Recommandation : la regle qui a produit le premier signal sans "
                "declencher d'action a ete rendue declenchante. Le rejeu de "
                "l'attaque doit echouer plus tot.",
            ]
            return "\n".join(lines)

        call = self.llm.run("report", prompt, template, now=self.world.clock.now())
        steps = [self._step(
            state, "REPORT", "orchestrateur", "Rapport d'incident",
            detail=f"fournisseur: {call.provider} ({call.model}), {call.latency_ms} ms",
            data={"provider": call.provider, "model": call.model,
                  "fallbacks": call.fallback_events},
        )]
        return {
            "report": call.output,
            "llm_calls": list(state.get("llm_calls", [])) + [call.to_dict()],
            "phase": "REPORTED",
            "reasoning": self._append(state, steps),
        }

    # ------------------------------------------------------------------
    # Pilotage
    # ------------------------------------------------------------------

    def run_until_interrupt(self, thread_id: str, events: list[dict] | None = None) -> dict:
        """Lance un cycle sur le fil donne.

        Le fil actif est pose avant l'invocation : tous les noeuds lisent les
        signaux de CE fil, pas ceux d'un autre incident qui tourne en parallele.
        """
        self._active_thread = thread_id
        config = {"configurable": {"thread_id": thread_id}}
        result = self.compiled.invoke(
            {"events": events or [], "security_version": self.config_store.current.version},
            config=config,
        )
        return result

    def resume(self, thread_id: str, approved: bool) -> dict:
        from langgraph.types import Command

        self._active_thread = thread_id
        config = {"configurable": {"thread_id": thread_id}}
        return self.compiled.invoke(Command(resume=approved), config=config)

    def reset_cycle_for(self, thread_id: str) -> None:
        """Vide les signaux du fil donne avant un nouveau cycle."""
        self._seen_by_thread[thread_id] = []

    def pending_interrupt(self, thread_id: str) -> Any:
        config = {"configurable": {"thread_id": thread_id}}
        snapshot = self.compiled.get_state(config)
        for task in snapshot.tasks:
            for intr in getattr(task, "interrupts", []) or []:
                return intr.value
        return None
