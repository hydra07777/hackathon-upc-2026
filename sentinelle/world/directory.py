"""Annuaire factice (AD) : utilisateurs, groupes, appartenances, sessions."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username    TEXT PRIMARY KEY,
    full_name   TEXT NOT NULL,
    is_admin    INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL DEFAULT 'ENABLED',   -- ENABLED | DISABLED
    token_epoch INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS groups (
    name        TEXT PRIMARY KEY,
    is_privileged INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS memberships (
    username    TEXT NOT NULL,
    group_name  TEXT NOT NULL,
    added_at    REAL NOT NULL,
    ticket      TEXT,
    PRIMARY KEY (username, group_name)
);
CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    username    TEXT NOT NULL,
    token_epoch INTEGER NOT NULL,
    created_at  REAL NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS change_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    username    TEXT NOT NULL,
    group_name  TEXT NOT NULL,
    ticket      TEXT
);
"""

SEED_USERS = [
    ("jdupont", "Jean Dupont", 0, "ENABLED", 0),
    ("mbernard", "Marie Bernard", 0, "ENABLED", 0),
    ("alabo", "Aminata Labo", 0, "ENABLED", 0),
    ("admin_ad", "Administrateur AD", 1, "ENABLED", 0),
    ("svc_monitoring", "Service Monitoring", 0, "ENABLED", 0),
    # Compte appat : jamais utilise legitimement. Toute authentification avec
    # lui doit faire monter le score au maximum (regle honeytoken).
    ("admin_backup", "Admin de secours (appat)", 1, "ENABLED", 0),
]

SEED_GROUPS = [
    ("Clients", 0),
    ("Employes", 0),
    ("Domain Admins", 1),
    ("Backup Operators", 1),
]

SEED_MEMBERSHIPS = [
    ("jdupont", "Clients", 0.0, "INIT"),
    ("mbernard", "Clients", 0.0, "INIT"),
    ("alabo", "Employes", 0.0, "INIT"),
    ("admin_ad", "Domain Admins", 0.0, "INIT"),
    ("svc_monitoring", "Employes", 0.0, "INIT"),
    ("admin_backup", "Backup Operators", 0.0, "INIT"),
]


class Directory:
    """L'annuaire. `write=False` donne une vue en lecture seule."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # -- peuplement --------------------------------------------------------

    def seed(self) -> None:
        cur = self.conn.cursor()
        cur.executemany(
            "INSERT OR REPLACE INTO users (username, full_name, is_admin, status, token_epoch) "
            "VALUES (?,?,?,?,?)",
            SEED_USERS,
        )
        cur.executemany(
            "INSERT OR REPLACE INTO groups (name, is_privileged) VALUES (?,?)",
            SEED_GROUPS,
        )
        cur.executemany(
            "INSERT OR REPLACE INTO memberships (username, group_name, added_at, ticket) "
            "VALUES (?,?,?,?)",
            SEED_MEMBERSHIPS,
        )
        self.conn.commit()

    def reset(self) -> None:
        cur = self.conn.cursor()
        for t in ("sessions", "memberships", "change_log", "users", "groups"):
            cur.execute(f"DELETE FROM {t}")
        self.conn.commit()
        self.seed()

    # -- lecture -----------------------------------------------------------

    def user(self, username: str) -> dict[str, Any] | None:
        r = self.conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(r) if r else None

    def users(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM users ORDER BY username")]

    def groups_of(self, username: str) -> list[str]:
        rows = self.conn.execute(
            "SELECT group_name FROM memberships WHERE username=? ORDER BY group_name", (username,)
        )
        return [r["group_name"] for r in rows]

    def is_privileged(self, username: str) -> bool:
        rows = self.conn.execute(
            "SELECT g.is_privileged FROM memberships m JOIN groups g ON g.name=m.group_name "
            "WHERE m.username=?",
            (username,),
        )
        return any(r["is_privileged"] for r in rows)

    def change_log(self, since: float = 0.0) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM change_log WHERE ts >= ? ORDER BY id", (since,)
        )
        return [dict(r) for r in rows]

    def session(self, session_id: str) -> dict[str, Any] | None:
        r = self.conn.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
        return dict(r) if r else None

    def active_sessions(self, username: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM sessions WHERE username=? AND revoked=0", (username,)
        )
        return [dict(r) for r in rows]

    def check_credentials(self, username: str, token_epoch: int) -> bool:
        """Un jeton d'une epoque anterieure est rejete : c'est l'effet de la
        rotation des secrets."""
        u = self.user(username)
        if not u or u["status"] != "ENABLED":
            return False
        return int(u["token_epoch"]) == int(token_epoch)

    # -- ecriture (reservee au monde et a l'executeur) ---------------------

    def add_to_group(self, username: str, group_name: str, ts: float, ticket: str | None) -> bool:
        if not self.user(username):
            return False
        cur = self.conn.cursor()
        cur.execute(
            "INSERT OR IGNORE INTO memberships (username, group_name, added_at, ticket) "
            "VALUES (?,?,?,?)",
            (username, group_name, ts, ticket),
        )
        cur.execute(
            "INSERT INTO change_log (ts, username, group_name, ticket) VALUES (?,?,?,?)",
            (ts, username, group_name, ticket),
        )
        self.conn.commit()
        return True

    def open_session(self, session_id: str, username: str, ts: float) -> None:
        u = self.user(username)
        if not u:
            return
        self.conn.execute(
            "INSERT OR REPLACE INTO sessions (id, username, token_epoch, created_at, revoked) "
            "VALUES (?,?,?,?,0)",
            (session_id, username, u["token_epoch"], ts),
        )
        self.conn.commit()

    def set_status(self, username: str, status: str) -> bool:
        cur = self.conn.cursor()
        cur.execute("UPDATE users SET status=? WHERE username=?", (status, username))
        self.conn.commit()
        return cur.rowcount > 0

    def revoke_sessions(self, username: str) -> int:
        cur = self.conn.cursor()
        cur.execute("UPDATE sessions SET revoked=1 WHERE username=? AND revoked=0", (username,))
        self.conn.commit()
        return cur.rowcount

    def rotate_token(self, username: str) -> bool:
        cur = self.conn.cursor()
        cur.execute("UPDATE users SET token_epoch = token_epoch + 1 WHERE username=?", (username,))
        self.conn.commit()
        return cur.rowcount > 0

    def status(self, username: str) -> str | None:
        u = self.user(username)
        return u["status"] if u else None
