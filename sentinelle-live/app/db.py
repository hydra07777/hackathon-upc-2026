"""Accès SQLite centralisé pour la banque fictive.

Toute requête SQL du projet passe par ce module. Les jalons suivants
peuvent réutiliser `create_schema`, `seed_demo` et `connect` sans
réécrire les routes.
"""

import os
import sqlite3
import hmac
import hashlib
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.schema import create_schema

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Données fictives, identiques à chaque création de base vide.
DEMO_CLIENTS: tuple[tuple[int, str, str, str, str], ...] = (
    (1, "Amina", "Tshibangu", "+243810000001", "2026-10-01T08:00:00Z"),
    (2, "Bruno", "Mukendi", "+243810000002", "2026-10-02T08:00:00Z"),
    (3, "Chantal", "Ilunga", "+243810000003", "2026-10-03T08:00:00Z"),
    (4, "David", "Ngoy", "+243810000004", "2026-10-04T08:00:00Z"),
    (5, "Esther", "Kalala", "+243810000005", "2026-10-05T08:00:00Z"),
    (6, "Fabrice", "Mbuyi", "+243810000006", "2026-10-06T08:00:00Z"),
    (7, "Grace", "Nsimba", "+243810000007", "2026-10-07T08:00:00Z"),
    (8, "Henri", "Okito", "+243810000008", "2026-10-08T08:00:00Z"),
    (9, "Irène", "Samba", "+243810000009", "2026-10-09T08:00:00Z"),
)

DEMO_ACCOUNTS: tuple[tuple[int, int, str], ...] = (
    (1, 1, "BK-100001"),
    (2, 1, "BK-100002"),
    (3, 2, "BK-100003"),
    (4, 3, "BK-100004"),
    (5, 3, "BK-100005"),
    (6, 4, "BK-100006"),
    (7, 5, "BK-100007"),
    (8, 6, "BK-100008"),
    (9, 6, "BK-100009"),
    (10, 7, "BK-100010"),
    (11, 8, "BK-100011"),
    (12, 9, "BK-100012"),
)

# (type, compte, montant en centimes, compte destinataire ou None)
DEMO_MOVEMENTS: tuple[tuple[str, int, int, int | None], ...] = (
    ("deposit", 1, 250_000, None),
    ("deposit", 2, 80_000, None),
    ("deposit", 3, 500_000, None),
    ("deposit", 4, 120_000, None),
    ("deposit", 5, 30_000, None),
    ("deposit", 6, 175_000, None),
    ("deposit", 7, 90_000, None),
    ("deposit", 8, 220_000, None),
    ("deposit", 9, 60_000, None),
    ("deposit", 10, 110_000, None),
    ("deposit", 11, 140_000, None),
    ("deposit", 12, 450_000, None),
    ("withdrawal", 1, 20_000, None),
    ("withdrawal", 6, 15_000, None),
    ("transfer", 3, 40_000, 4),
    ("transfer", 8, 25_000, 2),
    ("transfer", 12, 10_000, 7),
    ("withdrawal", 11, 5_000, None),
    ("deposit", 5, 5_000, None),
    ("transfer", 1, 30_000, 9),
)

ACCOUNT_SQL = """
SELECT id, client_id, account_number, balance_cents, currency, status
FROM accounts
WHERE id = ?
"""

TRANSACTION_SQL = """
SELECT
    t.id,
    t.account_id,
    t.type,
    t.amount_cents,
    t.counterparty_account_id,
    t.created_at,
    t.status,
    a.account_number AS account_number,
    c.account_number AS counterparty_account_number
FROM transactions AS t
JOIN accounts AS a ON a.id = t.account_id
LEFT JOIN accounts AS c ON c.id = t.counterparty_account_id
WHERE t.id = ?
"""

HISTORY_SQL = """
SELECT
    t.id,
    t.account_id,
    t.type,
    t.amount_cents,
    t.counterparty_account_id,
    t.created_at,
    t.status,
    a.account_number AS account_number,
    c.account_number AS counterparty_account_number
FROM transactions AS t
JOIN accounts AS a ON a.id = t.account_id
LEFT JOIN accounts AS c ON c.id = t.counterparty_account_id
WHERE t.account_id = ? OR t.counterparty_account_id = ?
ORDER BY t.created_at DESC, t.id DESC
"""


class DomainError(Exception):
    """Règle métier refusée. Les routes traduisent ceci en JSON HTTP."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


def utc_now() -> str:
    """Horodatage ISO 8601 UTC, avec le suffixe Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def db_path() -> Path:
    """Chemin du fichier SQLite. Surcharge interne : SENTINELLE_DB_PATH."""
    override = os.environ.get("SENTINELLE_DB_PATH")
    if override:
        return Path(override)
    return PROJECT_ROOT / "data" / "bank.db"


def connect() -> sqlite3.Connection:
    """Ouvre une connexion configurée. L'appelant doit la fermer."""
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    # isolation_level=None : on ouvre les transactions nous-mêmes (BEGIN IMMEDIATE).
    conn = sqlite3.connect(path, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    # DELETE (et non WAL) : le jalon 2 pourra copier un seul fichier.
    conn.execute("PRAGMA journal_mode = DELETE")
    return conn


def seed_demo(conn: sqlite3.Connection) -> None:
    """Insère le jeu fictif fixe. La base doit être vide."""
    conn.executemany(
        """
        INSERT INTO clients (id, first_name, last_name, phone, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        DEMO_CLIENTS,
    )
    conn.executemany(
        """
        INSERT INTO accounts (
            id, client_id, account_number, balance_cents, currency, status
        )
        VALUES (?, ?, ?, 0, 'USD', 'active')
        """,
        DEMO_ACCOUNTS,
    )
    base = datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc)
    for index, (tx_type, account_id, amount_cents, to_account_id) in enumerate(DEMO_MOVEMENTS):
        created_at = (base + timedelta(minutes=15 * index)).strftime("%Y-%m-%dT%H:%M:%SZ")
        _post_movement(conn, account_id, tx_type, amount_cents, to_account_id, created_at)


DEMO_USERS = (
    (1, "agent_physique", "Agent#Demo2026", "5349474e454c4c452d4147454e54", "agent_physique", "Agent physique"),
    (2, "admin", "Admin#Demo2026", "5349474e454c4c452d41444d494e", "admin", "Administrateur"),
)


def password_hash(password: str, salt_hex: str) -> str:
    """Produit un hachage reproductible avec un sel fixe."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        200_000,
    ).hex()


def seed_demo_users(conn: sqlite3.Connection) -> None:
    """Insère les deux utilisateurs fictifs fixes sans créer de secret aléatoire."""
    conn.executemany(
        """
        INSERT OR IGNORE INTO users (
            id, username, password_hash, salt, role, display_name, active
        )
        VALUES (?, ?, ?, ?, ?, ?, 1)
        """,
        (
            (
                user_id,
                username,
                password_hash(password, salt_hex),
                salt_hex,
                role,
                display_name,
            )
            for user_id, username, password, salt_hex, role, display_name in DEMO_USERS
        ),
    )


def init_database() -> Path:
    """Crée le fichier, le schéma, et les données fictives si la base est vide."""
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect()
    try:
        create_schema(conn)
        conn.execute("BEGIN")
        try:
            count = conn.execute("SELECT COUNT(*) AS n FROM clients").fetchone()["n"]
            if count == 0:
                seed_demo(conn)
            seed_demo_users(conn)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    finally:
        conn.close()
    return path


def list_clients() -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute(
            """
            SELECT id, first_name, last_name, phone, created_at
            FROM clients
            ORDER BY id
            """
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get_client_detail(client_id: int) -> dict | None:
    conn = connect()
    try:
        row = conn.execute(
            """
            SELECT id, first_name, last_name, phone, created_at
            FROM clients
            WHERE id = ?
            """,
            (client_id,),
        ).fetchone()
        if row is None:
            return None
        accounts = conn.execute(
            """
            SELECT id, client_id, account_number, balance_cents, currency, status
            FROM accounts
            WHERE client_id = ?
            ORDER BY id
            """,
            (client_id,),
        ).fetchall()
        detail = dict(row)
        detail["accounts"] = [dict(account) for account in accounts]
        return detail
    finally:
        conn.close()


def get_account(account_id: int) -> dict | None:
    conn = connect()
    try:
        row = conn.execute(ACCOUNT_SQL, (account_id,)).fetchone()
        if row is None:
            return None
        return dict(row)
    finally:
        conn.close()


def list_transactions(account_id: int) -> list[dict] | None:
    """Historique du compte, y compris les virements reçus. None si inconnu."""
    conn = connect()
    try:
        exists = conn.execute(
            "SELECT id FROM accounts WHERE id = ?",
            (account_id,),
        ).fetchone()
        if exists is None:
            return None
        rows = conn.execute(HISTORY_SQL, (account_id, account_id)).fetchall()
        return [_transaction_dict(row, _direction(row, account_id)) for row in rows]
    finally:
        conn.close()


def apply_transaction(
    account_id: int,
    tx_type: str,
    amount_cents: int,
    to_account_id: int | None,
) -> dict:
    """Enregistre une transaction et met à jour les soldes dans une seule transaction SQL."""
    with write_transaction() as conn:
        transaction_id = _post_movement(
            conn,
            account_id,
            tx_type,
            amount_cents,
            to_account_id,
            utc_now(),
        )
        transaction_row = conn.execute(TRANSACTION_SQL, (transaction_id,)).fetchone()
        account_row = conn.execute(ACCOUNT_SQL, (account_id,)).fetchone()
        counterparty_row = None
        if tx_type == "transfer" and to_account_id is not None:
            counterparty_row = conn.execute(ACCOUNT_SQL, (to_account_id,)).fetchone()
        direction = "in" if tx_type == "deposit" else "out"
        return {
            "transaction": _transaction_dict(transaction_row, direction),
            "account": dict(account_row),
            "counterparty_account": dict(counterparty_row) if counterparty_row else None,
        }


@contextmanager
def write_transaction():
    """Transaction d'écriture immédiate. Annule tout si une erreur est levée."""
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _post_movement(
    conn: sqlite3.Connection,
    account_id: int,
    tx_type: str,
    amount_cents: int,
    to_account_id: int | None,
    created_at: str,
) -> int:
    """Applique un mouvement déjà verrouillé par la transaction SQL du caller."""
    if tx_type not in ("deposit", "withdrawal", "transfer"):
        raise DomainError(422, "INVALID_REQUEST", "Type de transaction inconnu.")
    if not isinstance(amount_cents, int) or isinstance(amount_cents, bool) or amount_cents <= 0:
        raise DomainError(422, "INVALID_REQUEST", "Le montant doit être un entier de centimes supérieur à zéro.")
    if tx_type == "transfer":
        if to_account_id is None:
            raise DomainError(422, "INVALID_REQUEST", "to_account_id est obligatoire pour un virement.")
        if to_account_id == account_id:
            raise DomainError(422, "INVALID_REQUEST", "Le virement vers le même compte est interdit.")
    elif to_account_id is not None:
        raise DomainError(422, "INVALID_REQUEST", "to_account_id n'est autorisé que pour un virement.")

    source = conn.execute(ACCOUNT_SQL, (account_id,)).fetchone()
    if source is None:
        raise DomainError(404, "ACCOUNT_NOT_FOUND", "Compte introuvable.")
    if source["status"] != "active":
        raise DomainError(409, "ACCOUNT_INACTIVE", "Opération refusée : le compte est inactif.")

    destination = None
    if tx_type == "transfer":
        destination = conn.execute(ACCOUNT_SQL, (to_account_id,)).fetchone()
        if destination is None:
            raise DomainError(404, "COUNTERPARTY_NOT_FOUND", "Compte destinataire introuvable.")
        if destination["status"] != "active":
            raise DomainError(
                409,
                "COUNTERPARTY_INACTIVE",
                "Opération refusée : le compte destinataire est inactif.",
            )

    if tx_type == "deposit":
        credited = conn.execute(
            """
            UPDATE accounts
            SET balance_cents = balance_cents + ?
            WHERE id = ? AND status = 'active'
            """,
            (amount_cents, account_id),
        )
        if credited.rowcount != 1:
            raise DomainError(409, "ACCOUNT_INACTIVE", "Opération refusée : le compte est inactif.")
    elif tx_type == "withdrawal":
        debited = conn.execute(
            """
            UPDATE accounts
            SET balance_cents = balance_cents - ?
            WHERE id = ? AND status = 'active' AND balance_cents >= ?
            """,
            (amount_cents, account_id, amount_cents),
        )
        if debited.rowcount != 1:
            raise DomainError(409, "INSUFFICIENT_FUNDS", "Retrait refusé : solde insuffisant.")
    else:
        debited = conn.execute(
            """
            UPDATE accounts
            SET balance_cents = balance_cents - ?
            WHERE id = ? AND status = 'active' AND balance_cents >= ?
            """,
            (amount_cents, account_id, amount_cents),
        )
        if debited.rowcount != 1:
            raise DomainError(409, "INSUFFICIENT_FUNDS", "Virement refusé : solde insuffisant.")
        credited = conn.execute(
            """
            UPDATE accounts
            SET balance_cents = balance_cents + ?
            WHERE id = ? AND status = 'active'
            """,
            (amount_cents, to_account_id),
        )
        if credited.rowcount != 1:
            raise DomainError(
                409,
                "COUNTERPARTY_INACTIVE",
                "Opération refusée : le compte destinataire est inactif.",
            )

    cursor = conn.execute(
        """
        INSERT INTO transactions (
            account_id, type, amount_cents, counterparty_account_id, created_at, status
        )
        VALUES (?, ?, ?, ?, ?, 'completed')
        """,
        (
            account_id,
            tx_type,
            amount_cents,
            to_account_id if tx_type == "transfer" else None,
            created_at,
        ),
    )
    return int(cursor.lastrowid)


def _direction(row: sqlite3.Row, account_id: int) -> str:
    """Sens du mouvement pour le compte consulté."""
    if row["type"] == "deposit":
        return "in"
    if row["type"] == "withdrawal":
        return "out"
    if row["account_id"] == account_id:
        return "out"
    return "in"


def _transaction_dict(row: sqlite3.Row, direction: str) -> dict:
    return {
        "id": row["id"],
        "account_id": row["account_id"],
        "type": row["type"],
        "amount_cents": row["amount_cents"],
        "counterparty_account_id": row["counterparty_account_id"],
        "created_at": row["created_at"],
        "status": row["status"],
        "direction": direction,
        "account_number": row["account_number"],
        "counterparty_account_number": row["counterparty_account_number"],
    }
