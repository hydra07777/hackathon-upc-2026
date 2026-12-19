"""Sous-agent Donnees (zone interne).

Surveille les droits d'acces (AD) et l'integrite de l'application bancaire.
C'est lui qui detecte l'escalade de privileges puis la destruction.
"""

from __future__ import annotations

from typing import Any

from .base import BaseAgent, ReadOnlyWorldView
from ..types import Phase, Signal

# Groupes qui confèrent des droits d'administration.
PRIVILEGED_GROUPS = {"Domain Admins", "Backup Operators"}
# Comptes deja admins a l'etat initial : leur appartenance n'est pas une anomalie.
BASELINE_ADMINS = {"admin_ad", "admin_backup"}


class DonneesAgent(BaseAgent):
    agent_id = "donnees"
    zone = "interne"
    description = "Droits d'acces (AD) et integrite de l'application"

    rules = [
        "group_change_on_standard_account",
        "auth_inhabituelle_app",
        "suppression_massive",
        "honeytoken_usage",
    ]

    rule_actions = {
        # La revocation des sessions est une mesure de la phase ROTATE, pas du
        # confinement : la retirer avant la fin de l'attaque supprimerait la
        # session que l'attaquant utilise, et l'etape 5 ne pourrait plus avoir
        # lieu. Or le cas principal a besoin d'une vraie perte de donnees pour
        # que la resilience serve a quelque chose.
        "auth_inhabituelle_app": ["disable_account", "set_readonly"],
        # Apres durcissement : c'est cette regle qui bloque l'attaque a l'etape 3.
        # L'isolation du poste coupe le mouvement lateral, la desactivation du
        # compte refuse l'authentification : les deux barrieres sont necessaires.
        "group_change_on_standard_account": ["isolate_endpoint", "disable_account"],
        "honeytoken_usage": ["disable_account", "revoke_sessions", "set_readonly"],
    }

    actions = {
        "disable_account": {
            "phase": "CONTAIN",
            "reversible": True,
            "description": "Desactive le compte. Reversible.",
        },
        "revoke_sessions": {
            "phase": "ROTATE",
            "reversible": True,
            "description": "Revoque les sessions actives. Reversible.",
        },
        "set_readonly": {
            "phase": "CONTAIN",
            "reversible": True,
            "description": "Application en lecture seule. Reversible.",
        },
        "rotate_secrets_compromised": {
            "phase": "ROTATE",
            "reversible": True,
            "description": "Rotation du secret du compte compromis. Anciens jetons rejetes.",
        },
        "rotate_secrets_global": {
            "phase": "ROTATE",
            "reversible": False,
            "description": "Rotation globale des secrets. Irreversible : validation humaine.",
        },
    }

    def sense(self, view: ReadOnlyWorldView, events: list[dict[str, Any]]) -> list[Signal]:
        signals: list[Signal] = []
        ts = view.now()
        parent = self.trace(
            ts, "PERCEIVE", "Lecture des droits et de l'application",
            data={"service": view.app_service(), "accounts": view.account_count()},
        ).id

        # --- escalade de privileges --------------------------------------
        # Un changement de groupe vers un groupe privilegie SANS ticket de
        # changement est le signal. Avec un ticket valide, c'est une operation
        # legitime : c'est exactement le faux positif du cas de test 3.
        for change in view.change_log(since=0.0):
            user = change["username"]
            group = change["group_name"]
            ticket = change.get("ticket")
            if group not in PRIVILEGED_GROUPS or user in BASELINE_ADMINS:
                continue
            if ticket:
                self.trace(ts, "RULE_EVAL", "Changement de groupe legitime",
                           detail=f"ticket {ticket} present -> pas de signal",
                           data={"user": user, "group": group, "ticket": ticket},
                           parent_id=parent)
                continue
            s = self.emit_signal(
                ts, "group_change_on_standard_account", "ad",
                f"{user} ajoute a {group} sans ticket de changement",
                [f"{user} -> {group}",
                 "aucun ticket de changement",
                 "compte standard avant l'operation"],
                actor=user,
            )
            if s:
                self.trace(ts, "RULE_EVAL", "Regle group_change_on_standard_account",
                           detail="groupe privilegie + aucun ticket -> signal",
                           data={"rule": "group_change_on_standard_account",
                                 "user": user, "group": group, "ticket": None},
                           parent_id=parent)
                signals.append(s)

        # --- connexion a l'application avec droits eleves ----------------
        for ev in events:
            if ev["kind"] == "auth_to_app" and ev["data"].get("privileged"):
                s = self.emit_signal(
                    ts, "auth_inhabituelle_app", "app_primary",
                    "Authentification a l'application avec des droits eleves nouvellement acquis",
                    [f"session: {ev['data'].get('session')}",
                     f"acteur: {ev.get('actor')}",
                     "droits eleves non presents avant l'escalade"],
                    actor=ev.get("actor"),
                    event_id=ev.get("id"),
                )
                if s:
                    self.trace(ts, "RULE_EVAL", "Regle auth_inhabituelle_app",
                               detail="compte standard authentifie avec droits admin -> signal",
                               data={"rule": "auth_inhabituelle_app"},
                               parent_id=parent)
                    signals.append(s)

            # --- destruction ---------------------------------------------
            if ev["kind"] == "mass_deletion":
                affected = ev["data"].get("accounts_affected", 0)
                s = self.emit_signal(
                    ts, "suppression_massive", "app_primary",
                    f"Suppressions et corruptions massives : {affected} comptes touches",
                    [f"{affected} comptes detruits ou corrompus",
                     f"solde total restant: {ev['data'].get('total_balance')}",
                     f"comptes restants: {ev['data'].get('remaining')}"],
                    actor=ev.get("actor"),
                    event_id=ev.get("id"),
                )
                if s:
                    self.trace(ts, "RULE_EVAL", "Regle suppression_massive",
                               detail=f"{affected} comptes touches -> signal critique",
                               data={"rule": "suppression_massive", "affected": affected},
                               parent_id=parent)
                    signals.append(s)

        # --- honeytoken ----------------------------------------------------
        honey = view.honeytoken()
        if honey:
            for sess in view.active_sessions(honey):
                s = self.emit_signal(
                    ts, "honeytoken_usage", "ad",
                    f"Authentification avec le compte appat {honey}",
                    [f"session: {sess['id']}", "ce compte n'est jamais utilise legitimement"],
                    actor=honey,
                )
                if s:
                    self.trace(ts, "RULE_EVAL", "Regle honeytoken_usage",
                               detail="compte appat utilise -> score maximal",
                               data={"rule": "honeytoken_usage"}, parent_id=parent)
                    signals.append(s)

        return signals
