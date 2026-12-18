"""Registre de snapshots cote externe : ajout seul, chaine de hash.

L'interne POUSSE des snapshots. L'externe n'expose qu'une operation `append`.
Aucune suppression, aucune modification : c'est la propriete qui permet de
retrouver un etat sain meme si l'interne est entierement compromis.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Callable

SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots (
    id              TEXT PRIMARY KEY,
    ts              REAL NOT NULL,
    path            TEXT NOT NULL,
    db_hash         TEXT NOT NULL,
    prev_hash       TEXT NOT NULL,
    row_count       INTEGER NOT NULL,
    table_checksums TEXT NOT NULL,
    verified        INTEGER NOT NULL DEFAULT 0,
    sealed_by       TEXT NOT NULL DEFAULT 'externe'
);
CREATE TABLE IF NOT EXISTS tx_journal (
    id      TEXT PRIMARY KEY,
    ts      REAL NOT NULL,
    src     TEXT,
    dst     TEXT,
    amount  REAL NOT NULL,
    kind    TEXT NOT NULL
);
"""

GENESIS = "0" * 64


class SnapshotRegistry:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def reset(self) -> None:
        cur = self.conn.cursor()
        cur.execute("DELETE FROM snapshots")
        cur.execute("DELETE FROM tx_journal")
        self.conn.commit()

    # -- ajout seul --------------------------------------------------------

    def append(
        self,
        snap_id: str,
        ts: float,
        snapshot_path: Path,
        db_hash: str,
        row_count: int,
        table_checksums: dict[str, str],
    ) -> dict[str, Any]:
        prev = self.conn.execute(
            "SELECT db_hash FROM snapshots ORDER BY ts DESC, id DESC LIMIT 1"
        ).fetchone()
        prev_hash = prev["db_hash"] if prev else GENESIS
        self.conn.execute(
            "INSERT INTO snapshots "
            "(id, ts, path, db_hash, prev_hash, row_count, table_checksums, verified) "
            "VALUES (?,?,?,?,?,?,?,0)",
            (
                snap_id,
                ts,
                str(snapshot_path),
                db_hash,
                prev_hash,
                row_count,
                json.dumps(table_checksums, sort_keys=True),
            ),
        )
        self.conn.commit()
        return self.get(snap_id)

    def append_transaction(self, tx: dict[str, Any]) -> None:
        """Journal des transactions en ajout seul, replique vers l'externe."""
        self.conn.execute(
            "INSERT OR REPLACE INTO tx_journal (id, ts, src, dst, amount, kind) "
            "VALUES (?,?,?,?,?,?)",
            (tx["id"], tx["ts"], tx.get("src"), tx.get("dst"), tx["amount"], tx["kind"]),
        )
        self.conn.commit()

    def journal(self, since: float = 0.0, until: float | None = None) -> list[dict[str, Any]]:
        if until is None:
            rows = self.conn.execute("SELECT * FROM tx_journal WHERE ts >= ? ORDER BY ts, id", (since,))
        else:
            rows = self.conn.execute(
                "SELECT * FROM tx_journal WHERE ts >= ? AND ts <= ? ORDER BY ts, id",
                (since, until),
            )
        return [dict(r) for r in rows]

    # -- lecture -----------------------------------------------------------

    def get(self, snap_id: str) -> dict[str, Any]:
        r = self.conn.execute("SELECT * FROM snapshots WHERE id=?", (snap_id,)).fetchone()
        return dict(r) if r else {}

    def all(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM snapshots ORDER BY ts DESC")
        return [dict(r) for r in rows]

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) AS n FROM snapshots").fetchone()["n"]

    def mark_verified(self, snap_id: str, verified: bool) -> None:
        self.conn.execute(
            "UPDATE snapshots SET verified=? WHERE id=?", (1 if verified else 0, snap_id)
        )
        self.conn.commit()

    def chain_ok(self) -> bool:
        """Verifie la chaine de hash : detecte une suppression ou reecriture."""
        rows = self.conn.execute("SELECT * FROM snapshots ORDER BY ts, id").fetchall()
        prev = GENESIS
        for r in rows:
            if r["prev_hash"] != prev:
                return False
            prev = r["db_hash"]
        return True


def file_hash(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def choose_clean_snapshot(
    registry: SnapshotRegistry,
    t_first_anomaly: float,
    integrity_check: Callable[[dict[str, Any]], bool],
    safety_margin_s: float = 30.0,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Choisit le dernier snapshot sain.

    Retourne (snapshot, rejets). Chaque rejet est justifiable : c'est ce qui
    s'affiche dans l'interface pour expliquer le choix.
    """
    rejected: list[dict[str, Any]] = []
    for snap in sorted(registry.all(), key=lambda s: s["ts"], reverse=True):
        if snap["ts"] >= t_first_anomaly - safety_margin_s:
            rejected.append({
                "id": snap["id"],
                "reason": "trop proche du premier acces anormal",
                "detail": f"ts={snap['ts']:.0f}s >= {t_first_anomaly:.0f}s - {safety_margin_s:.0f}s",
            })
            continue

        path = Path(snap["path"])
        if not path.exists():
            rejected.append({"id": snap["id"], "reason": "fichier absent", "detail": str(path)})
            continue

        actual = file_hash(path)
        if actual != snap["db_hash"]:
            rejected.append({
                "id": snap["id"],
                "reason": "hash invalide : snapshot altere",
                "detail": f"attendu {snap['db_hash'][:12]}..., obtenu {actual[:12]}...",
            })
            registry.mark_verified(snap["id"], False)
            continue

        if not integrity_check(snap):
            rejected.append({
                "id": snap["id"],
                "reason": "controle d'integrite metier echoue",
                "detail": "comptes ou soldes incoherents",
            })
            registry.mark_verified(snap["id"], False)
            continue

        registry.mark_verified(snap["id"], True)
        return snap, rejected

    return None, rejected
