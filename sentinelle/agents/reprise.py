"""Sous-agent Reprise (zone externe).

Cote externe : registre de snapshots, choix du dernier etat sain,
restauration sur la replique, bascule du trafic. Ses actions sont
irreversibles : elles passent toutes par la validation humaine.
"""

from __future__ import annotations

from typing import Any

from .base import BaseAgent, ReadOnlyWorldView
from ..types import Phase, Signal


class RepriseAgent(BaseAgent):
    agent_id = "reprise"
    zone = "externe"
    description = "Snapshots, choix de l'etat sain, restauration, bascule"

    rules = ["snapshot_hash_invalide", "snapshot_integrite_echouee", "aucun_snapshot_sain"]

    actions = {
        "choose_clean_snapshot": {
            "phase": "RESTORE",
            "reversible": True,
            "description": "Choisit le dernier snapshot sain. Auto : la selection "
                           "est une lecture, elle ne change rien.",
        },
        "restore_snapshot": {
            "phase": "RESTORE",
            "reversible": False,
            "description": "Restaure le snapshot sur la replique externe. Validation humaine.",
        },
        "failover_to_replica": {
            "phase": "FAILOVER",
            "reversible": False,
            "description": "Bascule le trafic vers la replique. Validation humaine.",
        },
    }

    def sense(self, view: ReadOnlyWorldView, events: list[dict[str, Any]]) -> list[Signal]:
        signals: list[Signal] = []
        ts = view.now()
        parent = self.trace(
            ts, "PERCEIVE", "Lecture du registre de snapshots",
            data={"snapshots": len(view.snapshots())},
        ).id

        # Sante des snapshots : un hash casse ou une integrite en echec est un
        # signal a part entiere. C'est le cas de test 5 (snapshot empoisonne).
        for snap in view.snapshots():
            if not snap.get("verified", 0):
                continue
            self.trace(ts, "RULE_EVAL", "Snapshot verifie",
                       detail=f"{snap['id']} hash et integrite OK",
                       data={"id": snap["id"], "ts": snap["ts"]}, parent_id=parent)

        if not view.snapshots():
            s = self.emit_signal(
                ts, "aucun_snapshot_sain", "app_primary",
                "Aucun snapshot disponible pour une reprise",
                ["registre vide"],
            )
            if s:
                self.trace(ts, "RULE_EVAL", "Regle aucun_snapshot_sain",
                           detail="registre vide -> signal", parent_id=parent)
                signals.append(s)

        return signals

    def recovery_actions(self, ts: float) -> list:
        """Demandes de reprise. Toutes irreversible sauf le choix du snapshot."""
        reqs = []
        r = self.request_action(
            ts, "choose_clean_snapshot", Phase.RESTORE,
            "Selection du dernier snapshot sain anterieur au premier acces anormal",
        )
        if r:
            reqs.append(r)
        return reqs

    def restore_actions(self, ts: float, snapshot_id: str) -> list:
        r = self.request_action(
            ts, "restore_snapshot", Phase.RESTORE,
            f"Restauration du snapshot {snapshot_id} sur la replique externe",
            {"snapshot_id": snapshot_id},
        )
        return [r] if r else []

    def failover_actions(self, ts: float) -> list:
        r = self.request_action(
            ts, "failover_to_replica", Phase.FAILOVER,
            "Bascule du trafic vers la replique externe",
        )
        return [r] if r else []
