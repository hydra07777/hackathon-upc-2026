"""Postes utilisateurs simules : statut reseau et journal de processus.

Plusieurs postes, parce qu'un second incident peut arriver pendant que le
premier est encore en cours. Chaque poste a son propre statut reseau.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

KNOWN_PROCESSES = {
    "explorer.exe", "outlook.exe", "excel.exe", "word.exe", "chrome.exe",
}
KNOWN_HOSTS = {"AD-01", "APP-01"}


@dataclass
class Workstation:
    """Un poste employe. `ISOLATED` = coupe du reseau, mesure reversible."""

    hostname: str = "PC-JDUPONT"
    owner: str = "jdupont"
    network: str = "CONNECTED"        # CONNECTED | ISOLATED
    processes: list[dict[str, Any]] = field(default_factory=list)
    contacted_hosts: set[str] = field(default_factory=lambda: set(KNOWN_HOSTS))
    auth_burst: int = 0

    def reset(self) -> None:
        self.network = "CONNECTED"
        self.processes.clear()
        self.contacted_hosts = set(KNOWN_HOSTS)
        self.auth_burst = 0

    # -- ecriture (monde et executeur uniquement) -------------------------

    def start_process(self, ts: float, name: str, cmdline: str) -> None:
        self.processes.append({"ts": ts, "name": name, "cmdline": cmdline})

    def contact(self, host: str) -> None:
        self.contacted_hosts.add(host)

    def isolate(self) -> None:
        self.network = "ISOLATED"

    def reconnect(self) -> None:
        self.network = "CONNECTED"

    # -- lecture -----------------------------------------------------------

    def unknown_processes(self) -> list[dict[str, Any]]:
        return [p for p in self.processes if p["name"] not in KNOWN_PROCESSES]

    def unknown_hosts(self) -> list[str]:
        return sorted(self.contacted_hosts - KNOWN_HOSTS)

    def status(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "owner": self.owner,
            "network": self.network,
            "processes": len(self.processes),
            "unknown_processes": [p["name"] for p in self.unknown_processes()],
            "unknown_hosts": self.unknown_hosts(),
        }


class WorkstationFleet:
    """L'ensemble des postes. Remplacable par un poste unique : meme interface."""

    def __init__(self, specs: list[tuple[str, str]] | None = None):
        specs = specs or [("PC-JDUPONT", "jdupont"), ("PC-MBERNARD", "mbernard")]
        self._specs = list(specs)
        self.workstations: dict[str, Workstation] = {}
        self.reset()

    def reset(self) -> None:
        self.workstations = {
            host: Workstation(hostname=host, owner=owner) for host, owner in self._specs
        }

    def get(self, hostname: str) -> Workstation | None:
        return self.workstations.get(hostname)

    def by_owner(self, username: str) -> Workstation | None:
        for ws in self.workstations.values():
            if ws.owner == username:
                return ws
        return None

    def all(self) -> list[Workstation]:
        return list(self.workstations.values())

    def first(self) -> Workstation:
        return next(iter(self.workstations.values()))

    # -- compatibilite avec l'ancien code (poste unique) -------------------

    @property
    def network(self) -> str:
        return self.first().network

    def isolate(self, hostname: str | None = None) -> None:
        ws = self.get(hostname) if hostname else self.first()
        if ws:
            ws.isolate()

    def reconnect(self, hostname: str | None = None) -> None:
        ws = self.get(hostname) if hostname else self.first()
        if ws:
            ws.reconnect()

    def start_process(self, ts: float, name: str, cmdline: str,
                      hostname: str | None = None) -> None:
        ws = self.get(hostname) if hostname else self.first()
        if ws:
            ws.start_process(ts, name, cmdline)

    def contact(self, host: str, hostname: str | None = None) -> None:
        ws = self.get(hostname) if hostname else self.first()
        if ws:
            ws.contact(host)

    def unknown_processes(self, hostname: str | None = None) -> list[dict[str, Any]]:
        ws = self.get(hostname) if hostname else self.first()
        return ws.unknown_processes() if ws else []

    def unknown_hosts(self, hostname: str | None = None) -> list[str]:
        ws = self.get(hostname) if hostname else self.first()
        return ws.unknown_hosts() if ws else []

    def status(self, hostname: str | None = None) -> dict[str, Any]:
        if hostname:
            ws = self.get(hostname)
            return ws.status() if ws else {}
        return {
            "hostname": self.first().hostname,
            "network": self.first().network,
            "processes": len(self.first().processes),
            "unknown_processes": [p["name"] for p in self.first().unknown_processes()],
            "unknown_hosts": self.first().unknown_hosts(),
            "postes": {h: w.status() for h, w in self.workstations.items()},
        }

    def isolate_count(self) -> int:
        return sum(1 for w in self.workstations.values() if w.network == "ISOLATED")
