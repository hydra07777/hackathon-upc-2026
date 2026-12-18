"""Le monde simule, assemble : horloge, AD, application, poste, snapshots.

Point d'entree unique pour la simulation. Deux zones :
- `interne` : poste, AD, application primaire (ce que l'attaquant peut toucher)
- `externe` : registre de snapshots et journal de transactions (jamais
  accessibles en ecriture depuis l'interne)
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .world.bankapp import BankApp
from .world.clock import SimClock
from .world.directory import Directory
from .world.snapshots import SnapshotRegistry
from .world.workstation import Workstation


def default_data_dir() -> Path:
    env = os.environ.get("SENTINELLE_DATA")
    if env:
        return Path(env)
    return Path(__file__).resolve().parent.parent / "data"


@dataclass
class SimulatedWorld:
    """Tout l'etat simule, confine dans un repertoire local."""

    data_dir: Path = field(default_factory=default_data_dir)

    def __post_init__(self) -> None:
        self.data_dir = Path(self.data_dir)
        self.internal_dir = self.data_dir / "interne"
        self.external_dir = self.data_dir / "externe"
        self.internal_dir.mkdir(parents=True, exist_ok=True)
        self.external_dir.mkdir(parents=True, exist_ok=True)

        self.clock = SimClock()
        self.directory = Directory(self.internal_dir / "ad.db")
        self.app = BankApp(self.internal_dir / "bank.db", label="primary")
        self.replica = BankApp(self.external_dir / "bank_replica.db", label="replica")
        self.workstation = Workstation()
        self.registry = SnapshotRegistry(self.external_dir / "snapshots.db")
        self.snapshots_dir = self.external_dir / "snapshots"

        self.events: list[dict[str, Any]] = []
        self.tx_counter = 0
        self._seeded = False

    # -- cycle de vie ------------------------------------------------------

    def reset(self) -> None:
        """Remet le monde a l'etat initial. Utilise avant chaque rejeu.

        Windows verrouille un fichier SQLite tant que la connexion est
        ouverte : il faut donc fermer avant de supprimer.
        """
        for holder in (getattr(self, "directory", None), getattr(self, "app", None),
                       getattr(self, "replica", None), getattr(self, "registry", None)):
            if holder is not None and getattr(holder, "conn", None) is not None:
                try:
                    holder.conn.close()
                except Exception:  # pragma: no cover - fermeture best-effort
                    pass

        for db in (
            self.internal_dir / "ad.db",
            self.internal_dir / "bank.db",
            self.external_dir / "bank_replica.db",
            self.external_dir / "snapshots.db",
        ):
            if db.exists():
                db.unlink()
        if self.snapshots_dir.exists():
            shutil.rmtree(self.snapshots_dir)

        self.directory = Directory(self.internal_dir / "ad.db")
        self.app = BankApp(self.internal_dir / "bank.db", label="primary")
        self.replica = BankApp(self.external_dir / "bank_replica.db", label="replica")
        self.workstation = Workstation()
        self.registry = SnapshotRegistry(self.external_dir / "snapshots.db")
        self.clock = SimClock()
        self.events.clear()
        self.tx_counter = 0
        self._seeded = False
        self.seed()

    def seed(self) -> None:
        self.directory.seed()
        self.app.seed()
        self.replica.seed()
        self.workstation.reset()
        self._seeded = True

    # -- evenements --------------------------------------------------------

    def emit(self, ts: float, kind: str, asset: str, actor: str | None, data: dict[str, Any]) -> None:
        """Ajoute un fait brut au journal du monde. Aucun agent n'est prevenu
        directement : ils lisent le journal, comme des capteurs."""
        self.events.append({
            "ts": ts,
            "kind": kind,
            "asset": asset,
            "actor": actor,
            "data": data,
            "source": "world",
        })

    def drain_events(self) -> list[dict[str, Any]]:
        """Les agents consomment les faits produits depuis le dernier appel."""
        items = list(self.events)
        self.events.clear()
        return items

    # -- trafic normal -----------------------------------------------------

    def simulate_normal_traffic(self, n: int = 4) -> None:
        """Transactions legitimes, pour que le monde ne soit pas vide."""
        import random

        rng = random.Random(int(self.clock.now() * 1000) + self.tx_counter)
        ids = [a["id"] for a in self.app.accounts()]
        for _ in range(n):
            if len(ids) < 2 or self.app.service() != "RUNNING":
                break
            src, dst = rng.sample(ids, 2)
            self.tx_counter += 1
            tx_id = f"TX{self.tx_counter:06d}"
            amount = round(rng.uniform(5, 180), 2)
            if self.app.transfer(tx_id, self.clock.now(), src, dst, amount):
                self.registry.append_transaction({
                    "id": tx_id,
                    "ts": self.clock.now(),
                    "src": src,
                    "dst": dst,
                    "amount": amount,
                    "kind": "virement",
                })

    # -- snapshots ---------------------------------------------------------

    def take_snapshot(self, snap_id: str | None = None) -> dict[str, Any]:
        """Prend un snapshot de l'application et le pousse vers l'externe.

        L'ecriture du fichier se fait cote externe : l'interne ne peut pas
        modifier un snapshot deja pousse.
        """
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        sid = snap_id or f"SNAP-{self.clock.now():07.0f}"
        path = self.snapshots_dir / f"{sid}.db"
        self.app.conn.commit()
        shutil.copy2(self.app.path, path)

        from .world.snapshots import file_hash

        return self.registry.append(
            snap_id=sid,
            ts=self.clock.now(),
            snapshot_path=path,
            db_hash=file_hash(path),
            row_count=self.app.account_count(),
            table_checksums=self.app.table_checksums(),
        )

    # -- etat partage (dashboard) -----------------------------------------

    def assets_state(self) -> dict[str, Any]:
        return {
            "workstation": self.workstation.network,
            "account_jdupont": self.directory.status("jdupont") or "UNKNOWN",
            "app_primary": self.app.service(),
            "app_replica": "ACTIVE" if self.app.traffic_target() == "replica" else "STANDBY",
            "traffic_target": self.app.traffic_target(),
        }

    def state_snapshot(self, phase: str, risk_score: float, security_version: str,
                       active_rules: list[str], snapshot_in_use: str | None = None) -> dict[str, Any]:
        """L'etat partage affiche par le dashboard (format du cas documente)."""
        return {
            "phase": phase,
            "assets": self.assets_state(),
            "snapshot_in_use": snapshot_in_use,
            "active_rules": active_rules,
            "security_version": security_version,
            "risk_score": round(risk_score, 1),
            "sim_time": self.clock.fmt(),
            "snapshots": self.registry.count(),
            "accounts": self.app.account_count(),
            "corrupted": self.app.corrupted_count(),
            "total_balance": round(self.app.total_balance(), 2),
        }
