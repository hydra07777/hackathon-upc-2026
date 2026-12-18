"""Application bancaire simulee : comptes, soldes, transactions, etat de service."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id      TEXT PRIMARY KEY,
    owner   TEXT NOT NULL,
    balance REAL NOT NULL,
    corrupt INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS transactions (
    id          TEXT PRIMARY KEY,
    ts          REAL NOT NULL,
    src         TEXT,
    dst         TEXT,
    amount      REAL NOT NULL,
    kind        TEXT NOT NULL,
    flagged     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS app_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

# 40 comptes, 1000 EUR chacun : suffisant pour qu'une destruction a 8 % soit
# visible (3 comptes) sans noyer l'affichage.
N_ACCOUNTS = 40
INITIAL_BALANCE = 1000.0


class BankApp:
    def __init__(self, path: Path, label: str = "primary"):
        self.path = Path(path)
        self.label = label
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # -- peuplement --------------------------------------------------------

    def seed(self) -> None:
        cur = self.conn.cursor()
        cur.executemany(
            "INSERT OR REPLACE INTO accounts (id, owner, balance, corrupt) VALUES (?,?,?,0)",
            [(f"C{idx:04d}", f"client{idx:04d}", INITIAL_BALANCE) for idx in range(1, N_ACCOUNTS + 1)],
        )
        cur.execute("INSERT OR REPLACE INTO app_state (key, value) VALUES ('service', 'RUNNING')")
        cur.execute("INSERT OR REPLACE INTO app_state (key, value) VALUES ('traffic_target', 'primary')")
        self.conn.commit()

    def reset(self) -> None:
        cur = self.conn.cursor()
        for t in ("transactions", "accounts", "app_state"):
            cur.execute(f"DELETE FROM {t}")
        self.conn.commit()
        self.seed()

    # -- lecture -----------------------------------------------------------

    def service(self) -> str:
        r = self.conn.execute("SELECT value FROM app_state WHERE key='service'").fetchone()
        return r["value"] if r else "DOWN"

    def traffic_target(self) -> str:
        r = self.conn.execute("SELECT value FROM app_state WHERE key='traffic_target'").fetchone()
        return r["value"] if r else self.label

    def accounts(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM accounts ORDER BY id")]

    def account_count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) AS n FROM accounts").fetchone()["n"]

    def corrupted_count(self) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) AS n FROM accounts WHERE corrupt=1 OR balance IS NULL"
        ).fetchone()["n"]

    def total_balance(self) -> float:
        r = self.conn.execute("SELECT COALESCE(SUM(balance),0) AS s FROM accounts").fetchone()
        return float(r["s"])

    def transactions(self, since: float = 0.0) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM transactions WHERE ts >= ? ORDER BY ts, id", (since,))
        return [dict(r) for r in rows]

    def table_checksums(self) -> dict[str, str]:
        """Empreinte de contenu par table, pour detecter une alteration."""
        out: dict[str, str] = {}
        for table in ("accounts", "transactions"):
            rows = self.conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()
            h = hashlib.sha256()
            for r in rows:
                h.update(repr(tuple(r)).encode("utf-8"))
            out[table] = h.hexdigest()
        return out

    def db_hash(self) -> str:
        """Empreinte du fichier SQLite, octet pour octet."""
        self.conn.commit()
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def integrity(self) -> dict[str, Any]:
        """Controles d'integrite metier, au-dela du simple hash."""
        try:
            fk = self.conn.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.Error:
            fk = "error"
        return {
            "sqlite_integrity": fk,
            "account_count": self.account_count(),
            "corrupted_count": self.corrupted_count(),
            "total_balance": round(self.total_balance(), 2),
            "expected_account_count": N_ACCOUNTS,
            "expected_total_balance": round(N_ACCOUNTS * INITIAL_BALANCE, 2),
        }

    # -- ecriture ----------------------------------------------------------

    def set_service(self, value: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO app_state (key, value) VALUES ('service', ?)", (value,)
        )
        self.conn.commit()

    def set_traffic_target(self, value: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO app_state (key, value) VALUES ('traffic_target', ?)", (value,)
        )
        self.conn.commit()

    def record_transaction(
        self, tx_id: str, ts: float, src: str | None, dst: str | None, amount: float, kind: str
    ) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO transactions (id, ts, src, dst, amount, kind, flagged) "
            "VALUES (?,?,?,?,?,?,0)",
            (tx_id, ts, src, dst, amount, kind),
        )
        self.conn.commit()

    def transfer(self, tx_id: str, ts: float, src: str, dst: str, amount: float) -> bool:
        """Virement : modifie reellement les soldes. Refuse hors RUNNING."""
        if self.service() != "RUNNING":
            return False
        a = self.conn.execute("SELECT balance FROM accounts WHERE id=?", (src,)).fetchone()
        b = self.conn.execute("SELECT id FROM accounts WHERE id=?", (dst,)).fetchone()
        if not a or not b or a["balance"] < amount:
            return False
        cur = self.conn.cursor()
        cur.execute("UPDATE accounts SET balance = balance - ? WHERE id=?", (amount, src))
        cur.execute("UPDATE accounts SET balance = balance + ? WHERE id=?", (amount, dst))
        cur.execute(
            "INSERT OR REPLACE INTO transactions (id, ts, src, dst, amount, kind, flagged) "
            "VALUES (?,?,?,?,?,'virement',0)",
            (tx_id, ts, src, dst, amount),
        )
        self.conn.commit()
        return True

    def destroy(self, ratio: float, rng) -> int:
        """Detruit reellement des lignes. Retourne le nombre de comptes touches.

        Deux formes de destruction : suppression de ligne et corruption de solde.
        C'est ce qui rend l'etape 5 du cas visible a l'ecran.
        """
        ids = [r["id"] for r in self.conn.execute("SELECT id FROM accounts ORDER BY id")]
        n = max(1, int(len(ids) * ratio))
        victims = rng.sample(ids, n)
        cur = self.conn.cursor()
        touched = 0
        for acc_id in victims:
            if rng.random() < 0.5:
                cur.execute("DELETE FROM accounts WHERE id=?", (acc_id,))
            else:
                cur.execute(
                    "UPDATE accounts SET balance = ?, corrupt = 1 WHERE id=?",
                    (-round(rng.uniform(100, 9999), 2), acc_id),
                )
            touched += 1
        self.conn.commit()
        return touched

    def restore_from(self, snapshot_path: Path) -> bool:
        """Remplace le contenu par celui d'un fichier de snapshot."""
        if not Path(snapshot_path).exists():
            return False
        src = sqlite3.connect(f"file:{snapshot_path}?mode=ro", uri=True)
        cur = self.conn.cursor()
        cur.execute("DELETE FROM transactions")
        cur.execute("DELETE FROM accounts")
        cur.execute("DELETE FROM app_state")
        for row in src.execute("SELECT * FROM accounts"):
            cur.execute(
                "INSERT INTO accounts (id, owner, balance, corrupt) VALUES (?,?,?,?)", tuple(row)
            )
        for row in src.execute("SELECT * FROM transactions"):
            cur.execute(
                "INSERT INTO transactions (id, ts, src, dst, amount, kind, flagged) "
                "VALUES (?,?,?,?,?,?,?)",
                tuple(row),
            )
        src.close()
        self.set_service("RUNNING")
        return True
