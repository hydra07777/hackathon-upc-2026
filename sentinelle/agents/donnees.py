"""Sous-agent Donnees (zone interne).

Surveille les droits d'acces (AD) et l'integrite de l'application bancaire.
C'est lui qui detecte l'escalade de privileges puis la destruction.
"""

from __future__ import annotations

from typing import Any

from .base import BaseAgent, ReadOnlyWorldView
from ..investigate import Question
from ..types import Phase, Signal

# Groupes qui confèrent des droits d'administration.
PRIVILEGED_GROUPS = {"Domain Admins", "Backup Operators"}
# Comptes deja admins a l'etat initial : leur appartenance n'est pas une anomalie.
BASELINE_ADMINS = {"admin_ad", "admin_backup"}


class DonneesAgent(BaseAgent):
    agent_id = "donnees"
    zone = "interne"
    description = "Droits d'acces (AD) et integrite de l'application"

    def __init__(self, config, llm=None):
        super().__init__(config)
        # Couche de modeles optionnelle. Sans elle, l'enquete deterministe
        # suffit : l'agent reste pleinement fonctionnel.
        self.llm = llm
        self.opinions: list[dict[str, Any]] = []
        # Changements de groupe deja enquetes. Sans cette memoire, l'agent
        # re-enquete le meme changement a chaque cycle, ce qui noie la trace
        # sous des doublons.
        self._investigated: set = set()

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
        # Un changement vers un groupe privilegie n'est PAS une alerte en soi :
        # un administrateur legitime le fait tous les jours. L'agent ouvre donc
        # une ENQUETE : il pose des questions au monde avant de conclure.
        #
        # Source : l'EVENEMENT `group_changed`, pas une relecture de la base.
        # Un agent qui interroge directement la base contourne le flux
        # d'evenements : il verrait l'etat, mais pas ce qui vient de se passer.
        for ev in events:
            if ev["kind"] != "group_changed":
                continue
            data = ev.get("data") or {}
            user = data.get("user") or ev.get("actor")
            group = data.get("group")
            if not user or group not in PRIVILEGED_GROUPS or user in BASELINE_ADMINS:
                continue

            # Un changement deja enquete n'est pas re-enquete : l'agent a deja
            # rendu son verdict, le refaire n'apporterait rien.
            if ev.get("id") in self._investigated:
                continue

            change = {
                "id": ev.get("id"),
                "username": user,
                "group_name": group,
                "ticket": data.get("ticket"),
                "ts": ev.get("ts", ts),
            }
            inv = self._investigate_group_change(view, change, ts, parent)
            if inv is None:
                continue
            self._investigated.add(ev.get("id"))

            if inv.suspicious:
                s = self.emit_signal(
                    ts, "group_change_on_standard_account", "ad",
                    f"{user} ajoute a {group} : {inv.verdict}",
                    [f"{a.label} : {a.value} -> {a.verdict}"
                     for a in inv.answers if a.suspicious],
                    actor=user,
                )
                if s:
                    signals.append(s)
            else:
                self.trace(
                    ts, "RULE_EVAL", "Enquete negative : pas de signal",
                    detail=inv.verdict,
                    data={"user": user, "group": group,
                          "investigation": inv.id},
                    parent_id=parent,
                )

        self._sense_events(view, events, ts, parent, signals)
        self._sense_blocked(view, events, ts, parent, signals)
        return signals

    def _investigate_group_change(self, view: ReadOnlyWorldView, change: dict,
                                  ts: float, parent: str | None):
        """Enquete sur un changement de groupe vers un groupe privilegie.

        Quatre questions, dans l'ordre du plus discriminant au plus fin. C'est
        ce qui fait la difference entre « j'ai vu un changement » et « j'ai
        compris ce qui se passe ».
        """
        user = change["username"]
        group = change["group_name"]
        ticket = change.get("ticket")

        inv = self.investigator.open(
            ts, f"{user} ajoute a {group}", parent_id=parent
        )

        # 1. Y a-t-il un ticket de changement ? C'est la question decisive :
        #    une operation legitime en a toujours un.
        self.investigator.ask(inv, Question(
            key="ticket",
            label="Un ticket de changement valide existe-t-il ?",
            asked=lambda: ticket or "aucun",
            expected_suspicious="aucun",
            verdict_suspicious="aucun ticket : operation non declaree",
            verdict_clean=f"ticket {ticket} : operation declaree",
        ), ts)

        # 2. Le compte etait-il standard avant ? Un admin qui modifie un groupe
        #    est normal ; un employe qui devient admin ne l'est pas.
        self.investigator.ask(inv, Question(
            key="profil",
            label="Le compte etait-il standard avant l'operation ?",
            asked=lambda: (
                "standard" if not self._was_admin(view, user, change) else "deja admin"
            ),
            expected_suspicious="standard",
            verdict_suspicious="compte standard promu : escalade",
            verdict_clean="le compte etait deja administrateur",
        ), ts)

        # 3. Le compte a-t-il des sessions actives anormales ?
        self.investigator.ask(inv, Question(
            key="sessions",
            label="Le compte a-t-il des sessions actives ?",
            asked=lambda: len(view.active_sessions(user)),
            expected_suspicious=True,
            verdict_suspicious="sessions actives : le compte est utilise",
            verdict_clean="aucune session active",
        ), ts)

        # 4. Le groupe vise donne-t-il des droits d'administration ?
        self.investigator.ask(inv, Question(
            key="groupe",
            label="Le groupe vise confere-t-il des droits d'administration ?",
            asked=lambda: group in PRIVILEGED_GROUPS,
            expected_suspicious=True,
            verdict_suspicious=f"{group} donne les pleins pouvoirs",
            verdict_clean="groupe sans privilege d'administration",
        ), ts)

        # On conclut a la majorite simple, mais un ticket valide a un droit de
        # veto : une operation declaree est legitime, meme si tout le reste
        # parait suspect. Sans ce veto, l'agent alertait sur les operations
        # d'administration normales.
        inv = self.investigator.conclude(inv, ts, threshold=0.5,
                                         veto_keys=("ticket",))

        # Etape C : le modele lit les preuves et donne son avis. Cet avis est
        # CONSULTATIF : il ne change ni le verdict, ni le signal, ni aucune
        # action. Il sert a expliquer, pas a decider.
        self._ask_opinion(inv, ts)
        return inv

    def _ask_opinion(self, inv, ts: float) -> None:
        """Demande l'avis du modele sur une enquete, si un modele est branche."""
        if self.llm is None:
            return
        from ..llm_opinion import ask_opinion

        summary = next(
            (s for s in self.investigator.summary() if s["id"] == inv.id), None
        )
        if summary is None:
            return
        opinion = ask_opinion(self.llm, summary, ts)
        self.opinions.append(opinion)

        self.trace(
            ts, "LLM", f"Avis du modele : {opinion['opinion_label']}",
            detail=f"{opinion['justification']} — "
                   f"[{opinion['provider']}/{opinion['model']}, "
                   f"{opinion['latency_ms']} ms] · {opinion['effect']}",
            data=opinion,
            parent_id=inv.steps[-1].id if inv.steps else None,
        )

    @staticmethod
    def _was_admin(view: ReadOnlyWorldView, user: str, change: dict) -> bool:
        """Le compte avait-il deja un groupe privilegie AVANT ce changement ?"""
        for other in view.change_log(since=0.0):
            if (other["username"] == user
                    and other["group_name"] in PRIVILEGED_GROUPS
                    and other["id"] != change.get("id")
                    and other["ts"] < change["ts"]):
                return True
        return False

    def _sense_events(self, view: ReadOnlyWorldView, events: list[dict[str, Any]],
                      ts: float, parent: str, signals: list[Signal]) -> None:
        """Regles sur les evenements du monde : connexion, destruction."""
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

    def _sense_blocked(self, view: ReadOnlyWorldView, events: list[dict[str, Any]],
                       ts: float, parent: str, signals: list[Signal]) -> None:
        """L'attaque a ete bloquee par le monde : il faut le DIRE.

        Sans ce signal, un operateur voit l'attaque s'arreter sans savoir
        pourquoi. C'est le reproche le plus grave qu'on puisse faire a un
        systeme de securite : il agit, mais ne rend pas compte.
        """
        for ev in events:
            if ev["kind"] not in ("blocked_connection", "blocked_destruction"):
                continue
            reason = (ev.get("data") or {}).get("reason", "raison inconnue")
            s = self.emit_signal(
                ts, "attaque_bloquee", ev.get("asset", "app_primary"),
                f"Attaque bloquee par le systeme : {reason}",
                [f"type : {ev['kind']}", f"raison : {reason}",
                 f"acteur : {ev.get('actor', '?')}"],
                actor=ev.get("actor"),
                event_id=ev.get("id"),
            )
            if s:
                s.data = {**(s.data or {}), "host": (ev.get("data") or {}).get("from_host")}
                self.trace(ts, "VERIFY", "Tentative d'attaque bloquee",
                           detail=f"{reason} — c'est le confinement qui a fonctionne",
                           data={"kind": ev["kind"], "reason": reason},
                           parent_id=parent)
                signals.append(s)
