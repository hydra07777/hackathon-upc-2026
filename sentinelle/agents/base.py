"""Contrat de plugin d'un sous-agent Sentinelle.

Un agent = un fichier Python dans ce paquet, ou une classe qui herite de
`BaseAgent` et s'enregistre. Ajouter un agent ne touche ni au graphe
LangGraph, ni a l'orchestrateur, ni aux autres agents.

Un agent :
- LIT le monde, via un `WorldView` en lecture seule
- EVALUE des regles deterministes
- EMET des signaux signes et des demandes d'action
- N'ECRIT JAMAIS dans le monde. Seul l'`ActionExecutor` a ce droit.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable

from ..investigate import Investigator
from ..types import ActionRequest, Phase, ReasoningStep, Signal


class ReadOnlyWorldView:
    """Vue en lecture seule du monde, donnee aux agents.

    Elle expose des copies, jamais les objets vivants : un agent qui tenterait
    de muter l'etat simule passerait par des copies et n'aurait aucun effet.
    Ce n'est pas une convention, c'est une incapacite structurelle.
    """

    def __init__(self, world):
        self._w = world

    # -- horloge -----------------------------------------------------------
    def now(self) -> float:
        return self._w.clock.now()

    # -- poste -------------------------------------------------------------
    def workstation(self) -> dict[str, Any]:
        return dict(self._w.workstation.status())

    def workstations(self) -> dict[str, Any]:
        """Tous les postes, pour les agents qui raisonnent par actif."""
        return {h: dict(w.status()) for h, w in self._w.workstation.workstations.items()}

    def unknown_processes(self, hostname: str | None = None) -> list[dict[str, Any]]:
        return [dict(p) for p in self._w.workstation.unknown_processes(hostname)]

    def unknown_hosts(self, hostname: str | None = None) -> list[str]:
        return list(self._w.workstation.unknown_hosts(hostname))

    # -- annuaire ----------------------------------------------------------
    def user(self, username: str) -> dict[str, Any] | None:
        u = self._w.directory.user(username)
        return dict(u) if u else None

    def groups_of(self, username: str) -> list[str]:
        return list(self._w.directory.groups_of(username))

    def is_privileged(self, username: str) -> bool:
        return self._w.directory.is_privileged(username)

    def change_log(self, since: float = 0.0) -> list[dict[str, Any]]:
        return [dict(c) for c in self._w.directory.change_log(since)]

    def active_sessions(self, username: str) -> list[dict[str, Any]]:
        return [dict(s) for s in self._w.directory.active_sessions(username)]

    def known_users(self) -> list[str]:
        return [u["username"] for u in self._w.directory.users()]

    def honeytoken(self) -> str | None:
        """Compte appat : son usage est toujours anormal."""
        u = self._w.directory.user("admin_backup")
        return "admin_backup" if u else None

    # -- application -------------------------------------------------------
    def app_service(self) -> str:
        return self._w.app.service()

    def account_count(self) -> int:
        return self._w.app.account_count()

    def corrupted_count(self) -> int:
        return self._w.app.corrupted_count()

    def total_balance(self) -> float:
        return self._w.app.total_balance()

    def recent_transactions(self, since: float) -> list[dict[str, Any]]:
        return [dict(t) for t in self._w.app.transactions(since)]

    def replica_total_balance(self) -> float:
        return self._w.replica.total_balance()

    # -- snapshots ---------------------------------------------------------
    def snapshots(self) -> list[dict[str, Any]]:
        return [dict(s) for s in self._w.registry.all()]

    def journal(self, since: float = 0.0, until: float | None = None) -> list[dict[str, Any]]:
        return [dict(j) for j in self._w.registry.journal(since, until)]


class BaseAgent(ABC):
    """Classe mere de tous les sous-agents.

    Les sous-classes declarent `agent_id`, `zone`, `description`, puis
    implementent `sense()`. Les actions declarees sont resolues par le
    registre ; rien n'est execute ici.
    """

    agent_id: str = ""
    zone: str = "interne"
    description: str = ""
    # Actions declarees par l'agent. Le registre les ajoute a la liste blanche
    # de l'executeur apres verification qu'elles existent reellement.
    actions: dict[str, dict[str, Any]] = {}
    # Regles que l'agent sait evaluer. Sert a l'affichage et a la validation.
    rules: list[str] = []
    # Actions declenchees par chaque regle. C'est le coeur du durcissement :
    # changer `action:` dans la configuration suffit a rendre la regle
    # declenchante, sans toucher au code de l'agent.
    rule_actions: dict[str, list[str]] = {}

    def __init__(self, config, llm=None):
        self.config = config
        # Couche de modeles optionnelle. Un agent peut s'en passer : l'enquete
        # deterministe suffit a produire un verdict. Quand elle est presente,
        # elle ne fournit qu'un avis consultatif.
        self.llm = llm
        self._steps: list[ReasoningStep] = []
        # Pose par le registre a l'enregistrement. Permet la DELEGATION : un
        # agent peut demander une action declaree par un autre, comme l'agent
        # identite qui demande au reseau d'isoler un poste. La liste blanche
        # reste la seule porte : une action que personne ne declare est refusee.
        self._registry = None
        # L'enqueteur : c'est lui qui fait la difference entre un script et un
        # agent. Il pose des questions au monde avant de conclure.
        self.investigator = Investigator(self.agent_id, self._trace_step)

    def _trace_step(self, ts, kind, title, detail="", data=None, parent_id=None):
        """Adaptateur : `Investigator` appelle avec des arguments nommes."""
        return self.trace(ts, kind, title, detail=detail, data=data, parent_id=parent_id)

    def set_registry(self, registry) -> None:
        self._registry = registry

    def owns_action(self, action: str) -> bool:
        return action in (self.actions or {})
    # -- a implementer -----------------------------------------------------

    @abstractmethod
    def sense(self, view: ReadOnlyWorldView, events: list[dict[str, Any]]) -> list[Signal]:
        """Evalue les regles sur les evenements du monde. Retourne des signaux."""

    # -- utilitaires fournis ----------------------------------------------

    def trace(self, ts: float, kind: str, title: str, detail: str = "",
              data: dict[str, Any] | None = None, parent_id: str | None = None) -> ReasoningStep:
        step = ReasoningStep(
            ts=ts, kind=kind, agent=self.agent_id, title=title,
            detail=detail, data=data or {}, parent_id=parent_id,
        )
        self._steps.append(step)
        return step

    def take_steps(self) -> list[ReasoningStep]:
        steps, self._steps = self._steps, []
        return steps

    def investigations(self) -> list[dict[str, Any]]:
        """Les enquetes menees par cet agent, pour l'affichage."""
        return self.investigator.summary()

    def emit_signal(
        self,
        ts: float,
        rule: str,
        asset: str,
        summary: str,
        evidence: list[str],
        actor: str | None = None,
        event_id: str | None = None,
    ) -> Signal | None:
        """Construit un signal a partir d'une regle de la configuration.

        Si la regle est absente de la configuration, l'agent se tait : il ne
        peut pas inventer une politique.
        """
        cfg = self.config.rule(rule)
        if not cfg:
            return None
        from ..types import ActionLevel, Severity

        return Signal(
            ts=ts,
            agent=self.agent_id,
            rule=rule,
            asset=cfg.get("asset", asset),
            severity=str(cfg.get("severity", Severity.MEDIUM.value)),
            action_level=str(cfg.get("action", ActionLevel.SURVEILLANCE.value)),
            summary=summary,
            evidence=evidence,
            actor=actor,
            event_id=event_id,
        )

    def request_action(
        self,
        ts: float,
        action: str,
        phase: Phase | str,
        reason: str,
        params: dict[str, Any] | None = None,
        origin: str = "rule",
    ) -> ActionRequest | None:
        """Demande une action. Elle n'est pas executee ici.

        Une action que PERSONNE ne declare est refusee avant meme d'etre
        signee : un agent ne peut pas elargir les pouvoirs du systeme.

        La delegation est permise, mais UNIQUEMENT pour les actions reversibles :
        un agent peut demander a un autre d'isoler un poste ou de desactiver un
        compte. Une action irreversible (bascule, restauration, rattrapage) ne
        peut etre demandee que par l'agent qui la possede. Sinon un agent
        peripherique pourrait declencher une bascule, ce qui est exactement le
        genre de privilege qu'on ne veut pas voir circuler.
        """
        owner = None
        if self.owns_action(action):
            owner = self.agent_id
        elif self._registry is not None:
            spec = None
            for agent in self._registry.all():
                if agent.owns_action(action):
                    owner = agent.agent_id
                    spec = agent.actions[action]
                    break
            if spec is not None and not spec.get("reversible", True):
                owner = None     # irreversible : pas de delegation
        if owner is None:
            return None

        p = phase.value if isinstance(phase, Phase) else str(phase)
        return ActionRequest(
            ts=ts,
            agent=self.agent_id,
            action=action,
            phase=p,
            reason=reason,
            params={**(params or {}), "owner": owner},
            origin=origin,
        )

    def heartbeat(self, ts: float) -> Signal:
        """Signal de vie. Son absence est traitee comme une alerte par
        l'orchestrateur (`perte de visibilite`)."""
        return Signal(
            ts=ts,
            agent=self.agent_id,
            rule="heartbeat",
            asset="agent",
            severity="info",
            action_level="surveillance",
            summary=f"{self.agent_id} en vie",
            evidence=[],
        )

    def reactions(self, signals: list[Signal], ts: float) -> list[ActionRequest]:
        """Demandes d'action declenchees par les regles qui ont reagi.

        Une regle en `surveillance` ne declenche rien. Une regle en `reversible`
        ou `irreversible` declenche les actions declarees dans `rule_actions`.
        La distinction reversible/irreversible ne decide pas ici si l'action
        part en approbation : c'est la reversibilite de l'ACTION qui le decide,
        cote executeur.
        """
        requests: list[ActionRequest] = []
        seen: set[str] = set()
        for sig in signals:
            if sig.action_level == "surveillance":
                continue
            for action in self.rule_actions.get(sig.rule, []):
                if action in seen:
                    continue
                phase = self.action_phase(action)
                if phase is None:
                    continue
                seen.add(action)
                req = self.request_action(
                    ts, action, phase,
                    f"Regle {sig.rule} : {sig.summary}",
                    {"actor": sig.actor, "rule": sig.rule,
                     "host": (sig.data or {}).get("host")},
                )
                if req:
                    requests.append(req)
        return requests

    def action_phase(self, action: str) -> str | None:
        """Phase d'une action, qu'elle soit a cet agent ou a un autre."""
        if self.owns_action(action):
            return self.actions[action]["phase"]
        if self._registry is not None:
            for agent in self._registry.all():
                if agent.owns_action(action):
                    return agent.actions[action]["phase"]
        return None

    def manifest(self) -> dict[str, Any]:
        return {
            "id": self.agent_id,
            "zone": self.zone,
            "description": self.description,
            "rules": list(self.rules),
            "actions": {
                name: {
                    "phase": spec.get("phase"),
                    "reversible": spec.get("reversible", True),
                    "description": spec.get("description", ""),
                }
                for name, spec in self.actions.items()
            },
        }
