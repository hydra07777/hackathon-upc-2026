"""Journalisation JSONL et miroir SQLite des événements de sécurité."""

import json
from pathlib import Path

from app.db import connect, utc_now

PROJECT_ROOT = Path(__file__).resolve().parents[1]
LOG_PATH = PROJECT_ROOT / "logs" / "auth.log.jsonl"


def write_security_event(
    event: str,
    username: str | None,
    source_ip: str,
    success: bool | None = None,
    reason: str | None = None,
    route: str | None = None,
) -> dict:
    """Écrit une ligne JSON complète sans jamais inclure un secret."""
    entry = {
        "timestamp": utc_now(),
        "event": event,
        "username": username,
        "source_ip": source_ip,
    }
    if success is not None:
        entry["success"] = success
    if reason is not None:
        entry["reason"] = reason
    if route is not None:
        entry["route"] = route

    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")

    if event in ("login_attempt", "login_success", "logout"):
        conn = connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO login_logs (
                    timestamp, username, source_ip, success, reason
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    entry["timestamp"],
                    username or "",
                    source_ip,
                    1 if success else 0,
                    reason or "ok",
                ),
            )
            conn.commit()
        finally:
            conn.close()
    return entry
