"""Journal d'etat des actions : rend chaque action idempotente.

PROBLEME REEL. Dans un systeme de securite, rejouer une action qui a deja ete
faite ne doit rien changer. Isoler deux fois un poste deja isole, c'est du bruit
dans le journal et une fausse alerte pour l'operateur. Sans cette propriete, une
deuxieme simulation qui repasse sur un agent ayant deja traite un cas donne
l'impression que le systeme reagit, alors qu'il ne fait que repeter.

Chaque action declare donc son `state_key` : la cle de l'etat qu'elle vise.
Avant d'executer, l'executeur regarde si l'etat est deja celui vise. Si oui,
l'action est journalisee `ALREADY_SATISFIED` : aucune ecriture, mais une trace
explicite. C'est ce qui rend le systeme lisible quand plusieurs simulations se
chevauchent.
"""

from __future__ import annotations

from typing import Any, Callable

from .types import ActionRequest, ActionStatus


class ActionStateJournal:
    """Suit l'etat vise par chaque action et detecte les reexécutions inutiles."""

    def __init__(self, world):
        self.world = world
        self.applied: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # Lecture de l'etat courant pour chaque action
    # ------------------------------------------------------------------

    def current_state(self, action: str, params: dict[str, Any]) -> Any:
        """Etat actuellement observe pour l'action donnee."""
        w = self.world
        actor = params.get("actor") or "jdupont"

        if action in ("isolate_endpoint", "quarantine_permanente", "release_endpoint"):
            host = params.get("host")
            fleet = self.world.workstation
            if not host or host not in fleet.workstations:
                ws = fleet.by_owner(actor) if actor else None
                host = ws.hostname if ws else fleet.first().hostname
            ws = fleet.get(host)
            return ws.network if ws else None
        if action == "disable_account":
            return w.directory.status(actor)
        if action == "revoke_sessions":
            return len(w.directory.active_sessions(actor))
        if action in ("set_readonly", "freeze_sensitive_transactions"):
            return w.app.service()
        if action in ("rotate_secrets_compromised", "rotate_secrets_global"):
            u = w.directory.user(actor)
            return u["token_epoch"] if u else None
        if action == "choose_clean_snapshot":
            return self.applied.get("choose_clean_snapshot", {}).get("value")
        if action == "restore_snapshot":
            return self.applied.get("restore_snapshot", {}).get("value")
        if action == "failover_to_replica":
            return w.app.traffic_target()
        if action == "replay_transactions":
            return self.applied.get("replay_transactions", {}).get("value")
        return None

    def target_state(self, action: str, params: dict[str, Any]) -> Any:
        """Etat que l'action vise."""
        targets = {
            "isolate_endpoint": "ISOLATED",
            "quarantine_permanente": "ISOLATED",
            "release_endpoint": "CONNECTED",
            "disable_account": "DISABLED",
            "revoke_sessions": 0,
            "set_readonly": "READONLY",
            "freeze_sensitive_transactions": "READONLY",
            "failover_to_replica": "replica",
        }
        return targets.get(action)

    # ------------------------------------------------------------------
    # Decision
    # ------------------------------------------------------------------

    def already_satisfied(self, request: ActionRequest) -> tuple[bool, dict[str, Any]]:
        """L'action aurait-elle un effet ?

        Retourne (vrai, contexte). Le contexte sert a l'affichage : c'est ce
        qui explique pourquoi l'agent n'a rien fait.
        """
        action = request.action
        params = request.params or {}
        current = self.current_state(action, params)
        target = self.target_state(action, params)

        if target is not None and current == target:
            return True, {
                "state_key": self.state_key(request),
                "current": current,
                "target": target,
                "reason": f"deja a l'etat {target}",
            }

        # Actions sans cible simple (rotation, snapshot, rattrapage) : on regarde
        # si la meme demande a deja ete satisfaite.
        key = self.state_key(request)
        prev = self.applied.get(key)
        if prev is not None and prev.get("value") == current:
            return True, {
                "state_key": key,
                "current": current,
                "target": target,
                "reason": "meme demande deja satisfaite",
                "since": prev.get("ts"),
            }

        return False, {"state_key": key, "current": current, "target": target}

    def state_key(self, request: ActionRequest) -> str:
        """Cle unique de l'effet vise : action + sa cible."""
        params = request.params or {}
        actor = params.get("actor") or "jdupont"
        host = params.get("host") or "-"
        snap = params.get("snapshot_id") or "-"
        return f"{request.action}::{actor}::{host}::{snap}"

    def mark_applied(self, request: ActionRequest, ts: float) -> None:
        key = self.state_key(request)
        self.applied[key] = {
            "ts": ts,
            "value": self.current_state(request.action, request.params or {}),
            "agent": request.agent,
        }

    # ------------------------------------------------------------------
    # Memoire des agents : quels cas ont deja ete traites
    # ------------------------------------------------------------------

    def handled_cases(self) -> dict[str, list[dict[str, Any]]]:
        """Par agent, la liste des effets deja produits.

        C'est ce qui permet de dire a l'utilisateur : « cet agent a deja isole
        ce poste a T+03:08, la nouvelle demande n'a donc rien change ».
        """
        out: dict[str, list[dict[str, Any]]] = {}
        for key, info in self.applied.items():
            parts = key.split("::")
            action = parts[0]
            actor = parts[1] if len(parts) > 1 else "-"
            host = parts[2] if len(parts) > 2 else "-"
            snap = parts[3] if len(parts) > 3 else "-"
            out.setdefault(info["agent"], []).append({
                "action": action,
                "actor": actor,
                "host": host if host != "-" else None,
                "snapshot": snap if snap != "-" else None,
                "ts": info["ts"],
                "state": info["value"],
            })
        return out

    def reset(self) -> None:
        self.applied.clear()


# Actions qui ne changent pas un etat simple mais doivent rester idempotentes
# par leur cle de demande.
KEYED_ACTIONS = {
    "rotate_secrets_compromised",
    "rotate_secrets_global",
    "choose_clean_snapshot",
    "restore_snapshot",
    "replay_transactions",
}
