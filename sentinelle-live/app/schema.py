"""Schéma SQLite complet centralisé de l'application Sentinelle."""

import sqlite3
import hashlib
import json


TABLE_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS clients (
        id INTEGER PRIMARY KEY,
        first_name TEXT NOT NULL CHECK (length(trim(first_name)) > 0),
        last_name TEXT NOT NULL CHECK (length(trim(last_name)) > 0),
        phone TEXT NOT NULL CHECK (length(trim(phone)) > 0),
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY,
        client_id INTEGER NOT NULL REFERENCES clients(id),
        account_number TEXT NOT NULL UNIQUE CHECK (length(trim(account_number)) > 0),
        balance_cents INTEGER NOT NULL CHECK (balance_cents >= 0),
        currency TEXT NOT NULL CHECK (currency = 'USD'),
        status TEXT NOT NULL CHECK (status IN ('active', 'inactive'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS transactions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id INTEGER NOT NULL REFERENCES accounts(id),
        type TEXT NOT NULL CHECK (type IN ('deposit', 'withdrawal', 'transfer')),
        amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
        counterparty_account_id INTEGER REFERENCES accounts(id),
        created_at TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('completed', 'rejected')),
        CHECK (
            (
                type = 'transfer'
                AND counterparty_account_id IS NOT NULL
                AND counterparty_account_id <> account_id
            )
            OR
            (
                type <> 'transfer'
                AND counterparty_account_id IS NULL
            )
        )
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('agent_physique', 'admin')),
        display_name TEXT NOT NULL,
        active INTEGER NOT NULL CHECK (active IN (0, 1))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS login_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        username TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        success INTEGER NOT NULL CHECK (success IN (0, 1)),
        reason TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
    )
    """,
)

INDEX_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_accounts_client ON accounts(client_id)",
    "CREATE INDEX IF NOT EXISTS idx_transactions_account ON transactions(account_id)",
    "CREATE INDEX IF NOT EXISTS idx_transactions_counterparty ON transactions(counterparty_account_id)",
)


def create_schema(conn: sqlite3.Connection) -> None:
    """Crée toutes les tables du jalon 1 et prépare les tables du jalon 3."""
    for statement in TABLE_STATEMENTS:
        conn.execute(statement)
    for statement in INDEX_STATEMENTS:
        conn.execute(statement)


def schema_signature(conn: sqlite3.Connection) -> str:
    """Calcule l'empreinte déterministe des tables et de leurs colonnes."""
    tables: list[dict] = []
    rows = conn.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name"
    ).fetchall()
    for row in rows:
        table_name = row["name"]
        escaped_name = table_name.replace('"', '""')
        columns = conn.execute(
            f'PRAGMA table_info("{escaped_name}")'
        ).fetchall()
        tables.append({
            "name": table_name,
            "columns": [
                {
                    "name": column["name"],
                    "type": column["type"],
                    "notnull": column["notnull"],
                    "default": column["dflt_value"],
                    "pk": column["pk"],
                }
                for column in columns
            ],
        })
    payload = json.dumps(tables, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
