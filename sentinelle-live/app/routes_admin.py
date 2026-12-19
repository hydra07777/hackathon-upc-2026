"""Routes d'administration réservées au rôle admin."""

from fastapi import APIRouter, Depends, Query

from app.db import connect
from app.security import require_role


router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(require_role("admin"))],
)


@router.get("/users")
def list_users() -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute(
            """
            SELECT id, username, role, display_name, active
            FROM users
            ORDER BY id
            """
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


@router.get("/login-logs")
def list_login_logs(limit: int = Query(default=100, ge=1, le=1000)) -> list[dict]:
    conn = connect()
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, username, source_ip, success, reason
            FROM login_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
