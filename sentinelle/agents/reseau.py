"""Sous-agent Reseau / Equipements (zone interne).

Surveille le poste et les flux : processus inconnus, connexions vers des
machines jamais contactees, authentifications en rafale.
"""

from __future__ import annotations

from typing import Any

from .base import BaseAgent, ReadOnlyWorldView
from ..types import Phase, Signal


class ReseauAgent(BaseAgent):
    agent_id = "reseau"
    zone = "interne"
    description = "Poste infecte, mouvement lateral, frontiere de zone"

    rules = [
        "processus_inhabituel",
        "requetes_annuaire_en_pic",
        "connexion_machine_inconnue",
    ]

    rule_actions = {
        "connexion_machine_inconnue": ["isolate_endpoint"],
    }

    actions = {
        "isolate_endpoint": {
            "phase": "CONTAIN",
            "reversible": True,
            "description": "Coupe le poste du reseau. Reversible : on rebranche.",
        },
        "release_endpoint": {
            "phase": "VERIFY",
            "reversible": True,
            "description": "Rebranche le poste (utilise apres verification).",
        },
        "quarantine_permanente": {
            "phase": "CONTAIN",
            "reversible": False,
            "description": "Quarantaine durable. Irreversible : validation humaine.",
        },
    }

    def sense(self, view: ReadOnlyWorldView, events: list[dict[str, Any]]) -> list[Signal]:
        signals: list[Signal] = []
        ts = view.now()
        parent: str | None = None

        step = self.trace(ts, "PERCEIVE", "Lecture du poste et des flux",
                          data={"workstation": view.workstation()})
        parent = step.id
        for ev in events:
            if ev["kind"] == "process_started" and not ev["data"].get("known", True):
                s = self.emit_signal(
                    ts, "processus_inhabituel", "workstation",
                    f"Processus inconnu lance : {ev['data'].get('process')}",
                    [f"cmdline: {ev['data'].get('cmdline')}",
                     f"poste: {ev['data'].get('host')}"],
                    actor=ev.get("actor"),
                    event_id=ev.get("id"),
                )
                if s:
                    s.data = {**(s.data or {}), "host": ev["data"].get("host")}
                    self.trace(ts, "RULE_EVAL", "Regle processus_inhabituel",
                               detail="processus absent de la liste connue -> signal",
                               data={"rule": "processus_inhabituel", "fired": True},
                               parent_id=parent)
                    signals.append(s)

            if ev["kind"] == "directory_queries":
                ratio = ev["data"].get("queries", 0) / max(1, ev["data"].get("baseline", 1))
                if ratio >= 5:
                    s = self.emit_signal(
                        ts, "requetes_annuaire_en_pic", "ad",
                        f"Pic de requetes annuaire : {ev['data'].get('queries')} "
                        f"(base {ev['data'].get('baseline')})",
                        [f"ratio {ratio:.1f}x la base", f"acteur: {ev.get('actor')}"],
                        actor=ev.get("actor"),
                        event_id=ev.get("id"),
                    )
                    if s:
                        self.trace(ts, "RULE_EVAL", "Regle requetes_annuaire_en_pic",
                                   detail=f"{ratio:.1f}x la base, seuil 5x -> signal",
                                   data={"rule": "requetes_annuaire_en_pic", "ratio": round(ratio, 1)},
                                   parent_id=parent)
                        signals.append(s)

            if ev["kind"] == "auth_to_app":
                s = self.emit_signal(
                    ts, "connexion_machine_inconnue", "app_primary",
                    "Connexion a l'application depuis un poste qui ne l'a jamais contactee",
                    [f"poste: {ev['data'].get('from_host')}",
                     f"session: {ev['data'].get('session')}"],
                    actor=ev.get("actor"),
                    event_id=ev.get("id"),
                )
                if s:
                    s.data = {**(s.data or {}), "host": ev["data"].get("from_host")}
                    self.trace(ts, "RULE_EVAL", "Regle connexion_machine_inconnue",
                               detail="nouvel hote dans le journal de contact -> signal",
                               data={"rule": "connexion_machine_inconnue"},
                               parent_id=parent)
                    signals.append(s)

        # Contre-mesure : une fois le poste isole, l'agent ne peut plus rien
        # observer. Il le dit, sinon l'orchestrateur croirait a une panne.
        ws = view.workstation()
        if ws["network"] == "ISOLATED":
            self.trace(ts, "PERCEIVE", "Poste isole : visibilite reduite sur ce poste",
                       detail="les capteurs du poste ne remontent plus",
                       parent_id=parent)

        return signals
