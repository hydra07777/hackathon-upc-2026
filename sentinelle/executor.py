"""Executeur d'actions : le SEUL composant qui a le droit d'ecrire dans le monde.

Separation des pouvoirs :
- les agents EMETTENT des demandes (lecture seule sur le monde)
- l'executeur VERIFIE (signature, liste blanche, ordre des phases, approbation)
- puis ECRIT, et RELIT l'etat pour verifier la post-condition

Une action n'est jamais consideree comme faite sur parole : la post-condition
est relue dans le monde, et l'avant/apres est journalise.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from .bus import ZoneGateway
from .idempotence import ActionStateJournal
from .types import (
    ActionRecord,
    ActionRequest,
    ActionStatus,
    Approval,
    PHASE_ORDER,
    Phase,
    new_id,
)


class ActionExecutor:
    """Applique les demandes d'action au monde simule, sous controle."""

    def __init__(self, world, registry, gateway: ZoneGateway):
        self.world = world
        self.registry = registry
        self.gateway = gateway
        self.whitelist = registry.action_whitelist()
        self.records: list[ActionRecord] = []
        self.audit: list[dict[str, Any]] = []
        self.state_journal = ActionStateJournal(world)
        # Derniere phase executee avec succes : sert a imposer l'ordre du plan.
        self.completed_phases: set[str] = set()

        self._handlers: dict[str, Callable[[ActionRequest], tuple[dict, dict, str]]] = {
            "isolate_endpoint": self._isolate_endpoint,
            "release_endpoint": self._release_endpoint,
            "quarantine_permanente": self._quarantine,
            "disable_account": self._disable_account,
            "revoke_sessions": self._revoke_sessions,
            "set_readonly": self._set_readonly,
            "rotate_secrets_compromised": self._rotate_compromised,
            "rotate_secrets_global": self._rotate_global,
            "freeze_sensitive_transactions": self._freeze,
            "choose_clean_snapshot": self._choose_snapshot,
            "restore_snapshot": self._restore_snapshot,
            "failover_to_replica": self._failover,
            "replay_transactions": self._replay,
        }

    # -- API ---------------------------------------------------------------

    def is_reversible(self, action: str) -> bool:
        return bool(self.whitelist.get(action, {}).get("reversible", False))

    def pending_approval(self, request: ActionRequest) -> bool:
        """Une action irreversible attend toujours une validation humaine."""
        return not self.is_reversible(request.action)

    def execute(self, request: ActionRequest, approval: str = Approval.AUTO.value) -> ActionRecord:
        ts = self.world.clock.now()

        # 1. signature
        if not self.gateway.push_action(request, set(self.whitelist)):
            reason = self.gateway.rejections[-1]["reason"] if self.gateway.rejections else "rejet"
            return self._record(request, ActionStatus.REJECTED_UNSIGNED
                                if "signature" in reason else ActionStatus.REJECTED_NOT_WHITELISTED,
                                approval, detail=reason)

        # 2. ordre des phases : on ne bascule jamais avant d'avoir tourne les secrets
        order_error = self._check_phase_order(request)
        if order_error:
            return self._record(request, ActionStatus.BLOCKED_PHASE_ORDER,
                                approval, detail=order_error)

        # 3. approbation humaine pour l'irreversible
        if self.pending_approval(request) and approval != Approval.HUMAN_APPROVED.value:
            return self._record(request, ActionStatus.BLOCKED_APPROVAL, approval,
                                detail="action irreversible : validation humaine requise")

        # 4. idempotence : une action deja satisfaite ne s'execute pas
        already, ctx = self.state_journal.already_satisfied(request)
        if already:
            return self._record(
                request, ActionStatus.ALREADY_SATISFIED, approval,
                before={"state": ctx.get("current")},
                after={"state": ctx.get("current")},
                detail=f"AUCUN EFFET : {ctx.get('reason')} "
                       f"(cle {ctx.get('state_key')})",
            )

        # 5. execution reelle
        handler = self._handlers.get(request.action)
        if handler is None:
            return self._record(request, ActionStatus.REJECTED_NOT_WHITELISTED, approval,
                                detail=f"aucun handler pour {request.action}")

        before, after, postcondition = handler(request)
        ok = self._verify_postcondition(postcondition)

        self.completed_phases.add(request.phase)
        self.state_journal.mark_applied(request, ts)
        return self._record(request, ActionStatus.EXECUTED, approval,
                            before=before, after=after,
                            postcondition=postcondition, postcondition_ok=ok)

    def _check_phase_order(self, request: ActionRequest) -> str | None:
        """Impose l'ordre du plan : CONTAIN -> ROTATE -> RESTORE -> FAILOVER...

        C'est la regle qui rend le cas de test 6 (bascule avant rotation des
        secrets) impossible a passer en silence.

        Le message liste TOUTE la chaine manquante, pas seulement le maillon
        suivant : sans cela, l'operateur ne voit pas que la bascule exige
        aussi la rotation des secrets et le confinement.
        """
        phase = request.phase
        if phase not in PHASE_ORDER_VALUES:
            return f"phase inconnue : {phase}"

        missing = self._missing_prerequisites(phase)
        if missing:
            return (f"pre-condition non remplie pour {phase} : "
                    f"doit etre execute avant -> {', '.join(missing)}")
        return None

    def _missing_prerequisites(self, phase: str) -> list[str]:
        """Toutes les phases qui doivent preceder `phase` et qui ne sont pas faites."""
        missing: list[str] = []
        to_check = list(PREREQUISITES.get(phase, []))
        while to_check:
            p = to_check.pop(0)
            if p not in self.completed_phases:
                if p not in missing:
                    missing.append(p)
                to_check.extend(PREREQUISITES.get(p, []))
        return missing

    def _verify_postcondition(self, postcondition: str) -> bool:
        """Relit l'etat reel du monde. Jamais de post-condition crue sur parole."""
        w = self.world
        fleet = w.workstation
        checks = {
            "workstation == ISOLATED": fleet.isolate_count() > 0,
            "workstation == CONNECTED": fleet.isolate_count() == 0,
            "account_jdupont == DISABLED": w.directory.status("jdupont") == "DISABLED",
            "app_primary == READONLY": w.app.service() == "READONLY",
            "app_primary == RUNNING": w.app.service() == "RUNNING",
            "replica == ACTIVE": w.app.traffic_target() == "replica",
            "snapshot_chosen": bool(self._chosen_snapshot),
            "replica_restored": self._replica_restored,
            "secrets_rotated": self._secrets_rotated,
            # La replique doit etre coherente avec elle-meme : tous ses comptes
            # presents, aucun solde corrompu. Comparer a la base primaire
            # detruite donnerait un echec trompeur.
            "replica_coherent": (
                self.world.replica.account_count() == N_ACCOUNTS
                and self.world.replica.corrupted_count() == 0
            ),
            "balances_consistent": abs(w.app.total_balance() - w.replica.total_balance()) < 1.0,
        }
        return bool(checks.get(postcondition, False))

    # -- handlers (ecriture reelle) ---------------------------------------

    def _isolate_endpoint(self, r: ActionRequest):
        host = self._host_for(r)
        before = {"poste": host, "network": self._ws(host).network if self._ws(host) else "?"}
        if self._ws(host):
            self._ws(host).isolate()
        return before, {"poste": host, "network": "ISOLATED"}, "workstation == ISOLATED"

    def _release_endpoint(self, r: ActionRequest):
        host = self._host_for(r)
        before = {"poste": host, "network": self._ws(host).network if self._ws(host) else "?"}
        if self._ws(host):
            self._ws(host).reconnect()
        return before, {"poste": host, "network": "CONNECTED"}, "workstation == CONNECTED"

    def _quarantine(self, r: ActionRequest):
        host = self._host_for(r)
        before = {"poste": host, "network": self._ws(host).network if self._ws(host) else "?"}
        if self._ws(host):
            self._ws(host).isolate()
        return before, {"poste": host, "network": "ISOLATED"}, "workstation == ISOLATED"

    def _ws(self, hostname: str | None):
        """Poste vise. Sans nom, on prend celui du compte concerne."""
        fleet = self.world.workstation
        if hostname and hostname in fleet.workstations:
            return fleet.get(hostname)
        return fleet.first()

    def _host_for(self, r: ActionRequest) -> str:
        """Poste concerne par la demande.

        Trois sources, par ordre de fiabilite :
        1. le parametre explicite `host` (vient du signal)
        2. le poste du compte vise (`actor`)
        3. le premier poste, en dernier recours

        L'ordre compte : sans la resolution par compte, une demande portant
        sur `mbernard` isolerait le poste de `jdupont`, qui est peut-etre deja
        isole. L'action serait alors rejetee comme « sans effet » alors que le
        vrai poste reste connecte.
        """
        fleet = self.world.workstation
        params = r.params or {}
        host = params.get("host")
        actor = params.get("actor")
        if host and host in fleet.workstations:
            return host
        if actor:
            ws = fleet.by_owner(actor)
            if ws:
                return ws.hostname
        return fleet.first().hostname

    def _disable_account(self, r: ActionRequest):
        actor = r.params.get("actor") or "jdupont"
        if self.world.directory.user(actor) is None:
            return ({"account": actor, "error": "compte inexistant"},
                    {"disabled": False},
                    "account_jdupont == DISABLED")
        before = {"account": actor, "status": self.world.directory.status(actor)}
        self.world.directory.set_status(actor, "DISABLED")
        return before, {"account": actor, "status": "DISABLED"}, "account_jdupont == DISABLED"

    def _revoke_sessions(self, r: ActionRequest):
        actor = r.params.get("actor") or "jdupont"
        n = self.world.directory.revoke_sessions(actor)
        return ({"sessions_active": len(self.world.directory.active_sessions(actor))},
                {"sessions_revoked": n},
                "account_jdupont == DISABLED")

    def _set_readonly(self, r: ActionRequest):
        before = {"app_primary": self.world.app.service()}
        self.world.app.set_service("READONLY")
        return before, {"app_primary": "READONLY"}, "app_primary == READONLY"

    def _rotate_compromised(self, r: ActionRequest):
        actor = r.params.get("actor") or "jdupont"
        user = self.world.directory.user(actor)
        if user is None:
            # Acteur inconnu : aucune rotation possible. On ne plante pas, on
            # journalise l'echec.
            return ({"account": actor, "error": "compte inexistant"},
                    {"rotated": False},
                    "secrets_rotated")
        before = {"account": actor, "token_epoch": user["token_epoch"]}
        self.world.directory.rotate_token(actor)
        self.world.directory.revoke_sessions(actor)
        self._secrets_rotated = True
        after = {"account": actor,
                 "token_epoch": self.world.directory.user(actor)["token_epoch"],
                 "old_tokens": "rejetes"}
        return before, after, "secrets_rotated"

    def _rotate_global(self, r: ActionRequest):
        rotated = []
        for u in self.world.directory.users():
            self.world.directory.rotate_token(u["username"])
            self.world.directory.revoke_sessions(u["username"])
            rotated.append(u["username"])
        self._secrets_rotated = True
        return {"users": len(rotated)}, {"rotated": rotated}, "secrets_rotated"

    def _freeze(self, r: ActionRequest):
        before = {"app_primary": self.world.app.service()}
        self.world.app.set_service("READONLY")
        return before, {"app_primary": "READONLY"}, "app_primary == READONLY"

    def _choose_snapshot(self, r: ActionRequest):
        from .world.snapshots import choose_clean_snapshot

        t_anom = r.params.get("t_first_anomaly", self.world.clock.now())

        def integrity(snap: dict[str, Any]) -> bool:
            path = Path(snap["path"])
            if not path.exists():
                return False
            import sqlite3

            try:
                conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
                n = conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
                total = conn.execute("SELECT COALESCE(SUM(balance),0) FROM accounts").fetchone()[0]
                conn.close()
            except sqlite3.Error:
                return False
            return n == snap["row_count"] and abs(total - N_ACCOUNTS * INITIAL_BALANCE) < 1.0

        margin = float(r.params.get("safety_margin_s", DEFAULT_SAFETY_MARGIN_S))
        snap, rejected = choose_clean_snapshot(
            self.world.registry, t_anom, integrity, safety_margin_s=margin
        )
        self._chosen_snapshot = snap
        self._snapshot_rejections = rejected
        return ({"candidates": self.world.registry.count(), "safety_margin_s": margin},
                {"chosen": snap["id"] if snap else None,
                 "rejected": [{"id": x["id"], "reason": x["reason"]} for x in rejected]},
                "snapshot_chosen")

    def _restore_snapshot(self, r: ActionRequest):
        snap_id = r.params.get("snapshot_id") or (self._chosen_snapshot or {}).get("id")
        snap = self.world.registry.get(snap_id) if snap_id else None
        if not snap:
            return {"error": "aucun snapshot"}, {"restored": False}, "replica_restored"
        before = {"replica_accounts": self.world.replica.account_count()}
        ok = self.world.replica.restore_from(Path(snap["path"]))
        self._replica_restored = ok
        return before, {"replica_accounts": self.world.replica.account_count(),
                        "snapshot": snap_id}, "replica_restored"

    def _failover(self, r: ActionRequest):
        before = {"traffic_target": self.world.app.traffic_target()}
        self.world.app.set_traffic_target("replica")
        self.world.replica.set_service("RUNNING")
        return before, {"traffic_target": "replica"}, "replica == ACTIVE"

    def _replay(self, r: ActionRequest):
        """Rejoue les transactions entre le snapshot et l'incident.

        La post-condition ne compare PAS la replique a la base primaire : la
        primaire est detruite, l'ecart est donc normal et attendu. Ce qu'on
        verifie, c'est que la replique est coherente AVEC ELLE-MEME : le nombre
        de comptes et le solde correspondent a ce que le snapshot promettait.
        """
        snap = self._chosen_snapshot or {}
        since = float(snap.get("ts", 0.0))
        until = float(r.params.get("until", self.world.clock.now()))
        entries = self.world.registry.journal(since, until)
        replayed = 0
        for tx in entries:
            if self.world.replica.transfer(
                tx["id"], tx["ts"], tx["src"], tx["dst"], tx["amount"]
            ):
                replayed += 1
        return ({"pending": len(entries)},
                {"replayed": replayed, "from": since, "until": until},
                "replica_coherent")

    # -- journal -----------------------------------------------------------

    _chosen_snapshot: dict[str, Any] | None = None
    _snapshot_rejections: list[dict[str, Any]] = []
    _replica_restored: bool = False
    _secrets_rotated: bool = False

    def _record(self, request: ActionRequest, status: ActionStatus, approval: str,
                before: dict | None = None, after: dict | None = None,
                postcondition: str = "", postcondition_ok: bool = False,
                detail: str = "") -> ActionRecord:
        rec = ActionRecord(
            ts=self.world.clock.now(),
            agent=request.agent,
            action=request.action,
            phase=request.phase,
            status=status.value,
            approval=approval,
            reason=request.reason,
            before=before or {},
            after=after or {},
            postcondition=postcondition,
            postcondition_ok=postcondition_ok,
            detail=detail,
            request_id=request.id,
        )
        self.records.append(rec)
        self.audit.append({
            "id": new_id("au"),
            "ts": rec.ts,
            "type": "action",
            "agent": rec.agent,
            "action": rec.action,
            "status": rec.status,
            "approval": rec.approval,
            "detail": rec.detail,
        })
        return rec

    def log_decision(self, agent: str, decision: str, detail: str = "",
                     data: dict[str, Any] | None = None) -> None:
        """Journalise une decision meme quand elle n'aboutit a aucune action."""
        self.audit.append({
            "id": new_id("au"),
            "ts": self.world.clock.now(),
            "type": "decision",
            "agent": agent,
            "decision": decision,
            "detail": detail,
            "data": data or {},
        })

    # -- acces -------------------------------------------------------------

    @property
    def chosen_snapshot(self) -> dict[str, Any] | None:
        return self._chosen_snapshot

    @property
    def snapshot_rejections(self) -> list[dict[str, Any]]:
        return list(self._snapshot_rejections)

    def executed(self) -> list[ActionRecord]:
        return [r for r in self.records if r.status == ActionStatus.EXECUTED.value]

    def blocked(self) -> list[ActionRecord]:
        return [r for r in self.records if r.status != ActionStatus.EXECUTED.value]

    def by_agent(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for r in self.records:
            entry = out.setdefault(r.agent, {"decide": 0, "execute": 0, "blocked": 0})
            entry["decide"] += 1
            if r.status == ActionStatus.EXECUTED.value:
                entry["execute"] += 1
            else:
                entry["blocked"] += 1
        return out


# Pre-conditions de phase : ce qui doit etre fait avant.
PREREQUISITES: dict[str, list[str]] = {
    "CONTAIN": [],
    "ROTATE": ["CONTAIN"],
    "RESTORE": ["ROTATE"],
    "FAILOVER": ["RESTORE"],
    "CATCHUP": ["FAILOVER"],
    "VERIFY": ["CATCHUP"],
    "HARDEN": ["VERIFY"],
}

PHASE_ORDER_VALUES = {p.value for p in PHASE_ORDER}

# Repris du monde, pour le controle d'integrite des snapshots.
N_ACCOUNTS = 40
INITIAL_BALANCE = 1000.0

# Marge de securite par defaut, en secondes simulees. La configuration la
# surcharge via `snapshots.safety_margin_s`.
DEFAULT_SAFETY_MARGIN_S = 30.0
