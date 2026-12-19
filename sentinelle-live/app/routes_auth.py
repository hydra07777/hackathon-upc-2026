"""Connexion, identité courante et déconnexion."""

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from app.db import connect
from app.logging_json import write_security_event
from app.security import (
    create_session,
    get_source_ip,
    load_blocked_ips,
    require_user,
    verify_password,
)
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", status_code=200)
def login(payload: LoginIn, request: Request) -> dict:
    source_ip = get_source_ip(request)
    if source_ip in load_blocked_ips(PROJECT_ROOT):
        write_security_event(
            "login_attempt",
            payload.username,
            source_ip,
            success=False,
            reason="ip_blocked",
        )
        raise HTTPException(
            status_code=403,
            detail={"error": "IP bloquée", "code": "IP_BLOCKED"},
        )
    conn = connect()
    try:
        user = conn.execute(
            """
            SELECT id, username, password_hash, salt, role, display_name, active
            FROM users
            WHERE username = ?
            """,
            (payload.username,),
        ).fetchone()
    finally:
        conn.close()

    if user is None:
        write_security_event(
            "login_attempt",
            payload.username,
            source_ip,
            success=False,
            reason="unknown_user",
        )
        raise HTTPException(
            status_code=401,
            detail={"error": "Identifiants invalides", "code": "BAD_CREDENTIALS"},
        )

    valid_password = verify_password(
        payload.password,
        user["password_hash"],
        user["salt"],
    )
    if not valid_password or user["active"] != 1:
        write_security_event(
            "login_attempt",
            payload.username,
            source_ip,
            success=False,
            reason="bad_password",
        )
        raise HTTPException(
            status_code=401,
            detail={"error": "Identifiants invalides", "code": "BAD_CREDENTIALS"},
        )

    token = create_session(user["id"])
    write_security_event(
        "login_attempt",
        payload.username,
        source_ip,
        success=True,
        reason="ok",
    )
    return {"token": token, "role": user["role"]}


@router.get("/me")
def me(user: dict = Depends(require_user)) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "display_name": user["display_name"],
    }


@router.post("/logout")
def logout(request: Request, user: dict = Depends(require_user)) -> dict:
    authorization = request.headers.get("authorization", "")
    token = authorization.partition(" ")[2].strip()
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
        conn.commit()
    finally:
        conn.close()
    write_security_event(
        "logout",
        user["username"],
        get_source_ip(request),
        success=True,
        reason="ok",
    )
    return {"status": "logged_out"}
