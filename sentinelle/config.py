"""Configuration de securite versionnee et rechargeable a chaud.

La configuration porte la POLITIQUE (seuils, poids, niveau d'action des regles).
Les predicats de detection restent en Python, dans les plugins d'agents.
C'est ce decoupage qui rend le durcissement possible sans modifier de code :
on change `action: surveillance` en `action: reversible` dans un fichier.
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import yaml

from .types import ActionLevel, PHASE_ORDER, Phase

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


class SecurityConfig:
    """Une version de la configuration de securite."""

    def __init__(self, data: dict[str, Any], version: str, path: Path | None = None):
        self.data = data
        self.version = version
        self.path = path

    # -- lecture -----------------------------------------------------------

    @property
    def thresholds(self) -> dict[str, float]:
        return self.data["thresholds"]

    @property
    def weights(self) -> dict[str, float]:
        return self.data["weights"]

    @property
    def rules(self) -> dict[str, dict[str, Any]]:
        return self.data["rules"]

    @property
    def assets(self) -> dict[str, dict[str, float]]:
        return self.data["assets"]

    @property
    def correlation_window_s(self) -> float:
        return float(self.data.get("correlation_window_s", 300))

    @property
    def correlation_norm(self) -> int:
        return int(self.data.get("correlation_norm", 4))

    @property
    def snapshot_policy(self) -> dict[str, Any]:
        return self.data.get("snapshots", {})

    def rule(self, rule_id: str) -> dict[str, Any] | None:
        return self.rules.get(rule_id)

    def action_level(self, rule_id: str) -> ActionLevel:
        r = self.rules.get(rule_id)
        if not r:
            return ActionLevel.SURVEILLANCE
        return ActionLevel(r.get("action", "surveillance"))

    def rule_actions(self, rule_id: str) -> list[str]:
        r = self.rules.get(rule_id)
        if not r:
            return []
        return list(r.get("actions", []))

    # -- ecriture ----------------------------------------------------------

    def with_changes(self, changes: dict[str, dict[str, Any]], version: str) -> "SecurityConfig":
        """Retourne une nouvelle version, sans modifier celle-ci."""
        data = copy.deepcopy(self.data)
        for rule_id, patch in changes.items():
            if rule_id not in data["rules"]:
                raise KeyError(f"regle inconnue : {rule_id}")
            data["rules"][rule_id].update(patch)
        data["version"] = version
        return SecurityConfig(data, version)

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.data, sort_keys=False, allow_unicode=True)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_yaml(), encoding="utf-8")


class ConfigStore:
    """Charge, versionne et recharge a chaud la configuration de securite.

    Deux fichiers :
    - `config/security_config.yaml`  : la configuration VIVANTE, que le
      durcissement modifie (v1 -> v2)
    - `config/security_config.v1.yaml` : la REFERENCE v1, jamais modifiee

    `reset()` recopie la reference dans le fichier vivant. Sans cette
    separation, un reset depuis un disque deja en v2 resterait en v2.
    """

    def __init__(self, path: Path | None = None, reference: Path | None = None):
        self.path = Path(path) if path else CONFIG_DIR / "security_config.yaml"
        self.reference = Path(reference) if reference else CONFIG_DIR / "security_config.v1.yaml"
        self._current = self._load(self.path)
        self._history: list[SecurityConfig] = [self._current]

    @staticmethod
    def _load(path: Path) -> SecurityConfig:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return SecurityConfig(data, version=str(data.get("version", "v1")), path=path)

    @property
    def current(self) -> SecurityConfig:
        return self._current

    @property
    def history(self) -> list[SecurityConfig]:
        return list(self._history)

    def reload(self) -> SecurityConfig:
        """Relit le fichier depuis le disque. C'est le `hot reload`."""
        self._current = self._load(self.path)
        return self._current

    def apply(self, changes: dict[str, dict[str, Any]], version: str) -> SecurityConfig:
        """Ecrit une nouvelle version sur disque puis la recharge.

        L'ecriture passe par le fichier : un redemarrage du process relit la
        meme configuration, et le diff v1 -> v2 reste lisible par un humain.
        """
        new = self._current.with_changes(changes, version)
        new.save(self.path)
        self._current = self._load(self.path)
        self._history.append(self._current)
        return self._current

    def reset(self, version: str = "v1") -> SecurityConfig:
        """Revient a la reference v1, quoi qu'il y ait eu sur le disque."""
        if self.reference.exists():
            data = yaml.safe_load(self.reference.read_text(encoding="utf-8"))
            data["version"] = version
            self.path.write_text(
                yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8"
            )
        else:
            # Pas de reference : on repart de la premiere version chargee.
            original = self._history[0]
            original.save(self.path)
        self._current = self._load(self.path)
        self._history = [self._current]
        return self._current


def phase_index(phase: str | Phase) -> int:
    p = phase if isinstance(phase, Phase) else Phase(phase)
    return PHASE_ORDER.index(p)
