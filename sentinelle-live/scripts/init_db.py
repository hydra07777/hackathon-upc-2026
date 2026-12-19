"""Recrée une base Sentinelle identique à chaque exécution."""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.db import connect, db_path, password_hash, seed_demo
from app.schema import create_schema


TABLE_NAMES = ("clients", "accounts", "transactions", "users", "login_logs", "sessions")

DEMO_USERS = (
    (1, "agent_physique", "Agent#Demo2026", "5349474e454c4c452d4147454e54", "agent_physique", "Agent physique"),
    (2, "admin", "Admin#Demo2026", "5349474e454c4c452d41444d494e", "admin", "Administrateur"),
)


def main() -> None:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-journal", "-wal", "-shm"):
        sidecar = Path(str(path) + suffix)
        if sidecar.exists():
            sidecar.unlink()

    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        create_schema(conn)
        seed_demo(conn)
        conn.execute("DELETE FROM sessions")
        conn.execute("DELETE FROM login_logs")
        conn.execute("DELETE FROM users")
        conn.executemany(
            """
            INSERT INTO users (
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
        conn.commit()

        print(f"Base recréée : {path}")
        for table_name in TABLE_NAMES:
            count = conn.execute(
                f'SELECT COUNT(*) AS count FROM "{table_name}"'
            ).fetchone()["count"]
            print(f"{table_name}: {count}")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    main()
