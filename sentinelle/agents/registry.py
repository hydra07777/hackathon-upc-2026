"""Registre des sous-agents : decouverte automatique des plugins.

Ajouter un agent = deposer un fichier dans ce paquet. Au demarrage, le registre
importe chaque module, y cherche les classes qui heritent de `BaseAgent`,
instancie celles qui sont actives, et construit la liste blanche des actions.

Aucun noeud LangGraph n'est ajoute : le graphe a des phases fixes, les agents
sont des plugins appeles a l'interieur de ces phases.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from pathlib import Path
from typing import Any

from .base import BaseAgent

# Regles de coherence verifiees a l'enregistrement. Un plugin qui les viole
# est refuse au demarrage, pas en pleine demonstration.
ACTION_PHASES = {"CONTAIN", "ROTATE", "RESTORE", "FAILOVER", "CATCHUP", "VERIFY", "HARDEN"}


class AgentRegistry:
    def __init__(self, config, llm=None):
        self.config = config
        self.llm = llm
        self.agents: dict[str, BaseAgent] = {}
        self.errors: list[str] = []
        self._discover()

    # -- decouverte --------------------------------------------------------

    def _discover(self) -> None:
        package_dir = Path(__file__).resolve().parent
        for module_info in pkgutil.iter_modules([str(package_dir)]):
            name = module_info.name
            if name in ("base", "registry") or name.startswith("_"):
                continue
            try:
                module = importlib.import_module(f"{__package__}.{name}")
            except Exception as exc:  # pragma: no cover - garde-fou de demo
                self.errors.append(f"{name}: import impossible ({exc})")
                continue
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if not issubclass(obj, BaseAgent) or obj is BaseAgent:
                    continue
                if not getattr(obj, "agent_id", ""):
                    continue
                self._register(obj)

    def _register(self, cls: type[BaseAgent]) -> None:
        agent_id = cls.agent_id
        if agent_id in self.agents:
            self.errors.append(f"{agent_id}: identifiant deja utilise")
            return
        try:
            instance = cls(self.config, self.llm)
        except TypeError:
            # Agent qui ne prend pas de couche de modeles : c'est son droit.
            try:
                instance = cls(self.config)
            except Exception as exc:  # pragma: no cover
                self.errors.append(f"{agent_id}: instanciation impossible ({exc})")
                return
        except Exception as exc:  # pragma: no cover
            self.errors.append(f"{agent_id}: instanciation impossible ({exc})")
            return

        for action, spec in (instance.actions or {}).items():
            if spec.get("phase") not in ACTION_PHASES:
                self.errors.append(
                    f"{agent_id}.{action}: phase invalide "
                    f"({spec.get('phase')}), attendu une de {sorted(ACTION_PHASES)}"
                )
                return

        self.agents[agent_id] = instance
        for agent in self.agents.values():
            agent.set_registry(self)

    # -- acces -------------------------------------------------------------

    def get(self, agent_id: str) -> BaseAgent | None:
        return self.agents.get(agent_id)

    def all(self) -> list[BaseAgent]:
        return list(self.agents.values())

    def ids(self) -> list[str]:
        return sorted(self.agents)

    # -- liste blanche -----------------------------------------------------

    def action_whitelist(self) -> dict[str, dict[str, Any]]:
        """Actions autorisees, avec leur phase et leur reversibilite.

        L'executeur refuse tout ce qui n'est pas ici. Un agent ne peut pas
        elargir cette liste : elle est construite a partir des declarations
        verifiees a l'enregistrement.
        """
        out: dict[str, dict[str, Any]] = {}
        for agent in self.agents.values():
            for action, spec in (agent.actions or {}).items():
                out[action] = {
                    "agent": agent.agent_id,
                    "zone": agent.zone,
                    "phase": spec.get("phase"),
                    "reversible": bool(spec.get("reversible", True)),
                    "description": spec.get("description", ""),
                }
        return out

    def reversible_actions(self) -> set[str]:
        return {a for a, s in self.action_whitelist().items() if s["reversible"]}

    def irreversible_actions(self) -> set[str]:
        return {a for a, s in self.action_whitelist().items() if not s["reversible"]}

    def manifests(self) -> list[dict[str, Any]]:
        return [a.manifest() for a in sorted(self.agents.values(), key=lambda x: x.agent_id)]

    def rules_by_agent(self) -> dict[str, list[str]]:
        return {a.agent_id: list(a.rules) for a in self.all()}
