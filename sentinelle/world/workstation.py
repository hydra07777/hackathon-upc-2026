"""Poste utilisateur simule : statut reseau et journal de processus."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Workstation:
    """Poste de l'employe. `ISOLATED` = coupe du reseau, mesures reversibles."""

    hostname: str = "PC-JDUPONT"
    network: str = "CONNECTED"        # CONNECTED | ISOLATED
    processes: list[dict[str, Any]] = field(default_factory=list)
    known_processes: set[str] = field(default_factory=lambda: {
        "explorer.exe", "outlook.exe", "excel.exe", "word.exe", "chrome.exe",
    })
    contacted_hosts: set[str] = field(default_factory=lambda: {"AD-01", "APP-01"})
    auth_burst: int = 0

    def reset(self) -> None:
        self.network = "CONNECTED"
        self.processes.clear()
        self.contacted_hosts = {"AD-01", "APP-01"}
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
        return [p for p in self.processes if p["name"] not in self.known_processes]

    def unknown_hosts(self) -> list[str]:
        return sorted(self.contacted_hosts - {"AD-01", "APP-01"})

    def status(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "network": self.network,
            "processes": len(self.processes),
            "unknown_processes": [p["name"] for p in self.unknown_processes()],
            "unknown_hosts": self.unknown_hosts(),
        }
