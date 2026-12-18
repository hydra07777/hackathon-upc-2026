"""Sous-agent Argent (zone interne).

Surveille la coherence des transactions : soldes entre primaire et replique,
transactions anormales pendant l'attaque. Il ne bloque rien pendant
l'incident : sa valeur est dans le rattrapage, cote externe, apres la bascule.
"""

from __future__ import annotations

from typing import Any

from .base import BaseAgent, ReadOnlyWorldView
from ..types import Phase, Signal


class ArgentAgent(BaseAgent):
    agent_id = "argent"
    zone = "interne"
    description = "Coherence des transactions et des soldes"

    rules = ["transaction_anormale", "ecart_soldes"]

    rule_actions = {
        "transaction_anormale": ["freeze_sensitive_transactions"],
    }

    actions = {
        "freeze_sensitive_transactions": {
            "phase": "CONTAIN",
            "reversible": True,
            "description": "Gele les transactions sensibles. Reversible.",
        },
        "replay_transactions": {
            "phase": "CATCHUP",
            "reversible": False,
            "description": "Rejoue les transactions entre le snapshot et l'incident "
                           "depuis le journal externe. Validation humaine.",
        },
    }

    def sense(self, view: ReadOnlyWorldView, events: list[dict[str, Any]]) -> list[Signal]:
        signals: list[Signal] = []
        ts = view.now()
        parent = self.trace(
            ts, "PERCEIVE", "Lecture des soldes et des transactions",
            data={
                "primary_balance": round(view.total_balance(), 2),
                "replica_balance": round(view.replica_total_balance(), 2),
                "service": view.app_service(),
            },
        ).id

        # Ecart de soldes entre primaire et replique : signal de destruction
        # ou de fraude, selon le sens de l'ecart.
        primary = view.total_balance()
        replica = view.replica_total_balance()
        if abs(primary - replica) > 1.0:
            s = self.emit_signal(
                ts, "ecart_soldes", "app_primary",
                f"Ecart de soldes primaire/replique : {primary - replica:,.2f}",
                [f"primaire: {primary:,.2f}", f"replique: {replica:,.2f}",
                 f"ecart: {primary - replica:,.2f}"],
            )
            if s:
                self.trace(ts, "RULE_EVAL", "Regle ecart_soldes",
                           detail=f"ecart {primary - replica:,.2f} > 1.00 -> signal",
                           data={"rule": "ecart_soldes", "gap": round(primary - replica, 2)},
                           parent_id=parent)
                signals.append(s)

        # Transactions anormales : montant eleve pendant une phase d'attaque.
        for tx in view.recent_transactions(since=max(0.0, ts - 300)):
            if tx["amount"] >= 5000:
                s = self.emit_signal(
                    ts, "transaction_anormale", "app_primary",
                    f"Transaction anormale : {tx['amount']:,.2f} ({tx['kind']})",
                    [f"id: {tx['id']}", f"montant: {tx['amount']:,.2f}",
                     f"{tx.get('src')} -> {tx.get('dst')}"],
                )
                if s:
                    self.trace(ts, "RULE_EVAL", "Regle transaction_anormale",
                               detail=f"{tx['amount']:,.2f} >= 5000 -> signal",
                               data={"rule": "transaction_anormale", "amount": tx["amount"]},
                               parent_id=parent)
                    signals.append(s)

        return signals
