"""Authentification par session pour les routes protégées du jalon 3."""

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, HTTPException, Request

from app.db import connect, utc_now
from app.logging_json import write_security_event


def get_source_ip(request: Request) -> str:
    """Retourne l'IP simulée valide de X-Source-IP, sinon l'adresse cliente."""
    header = request.headers.get("x-source-ip")
    if header:
        try:
            ipaddress.IPv4Address(header.strip())
            return header.strip()
        except ipaddress.AddressValueError:
            pass
    client = request.client
    fallback = client.host if client is not None else "127.0.0.1"
    try:
        ipaddress.IPv4Address(fallback)
        return fallback
    except ipaddress.AddressValueError:
        return "127.0.0.1"


def blocked_ips_path(project_root: Path) -> Path:
    """Chemin du fichier de blocage.

    Par defaut : `<projet>/data/blocked_ips.json`. Surchargeable par
    SENTINELLE_BLOCKED_FILE, ce qui permet de mettre le fichier de blocage
    sur un volume distinct de la base. L'agent n'a alors acces qu'a ce
    fichier, et pas a la base de l'application.
    """
    override = os.environ.get("SENTINELLE_BLOCKED_FILE")
    if override:
        return Path(override)
    return project_root / "data" / "blocked_ips.json"


def load_blocked_ips(project_root: Path) -> list[str]:
    """Lit la liste noire à chaque requête et la protège contre les fichiers invalides."""
    blocked_path = blocked_ips_path(project_root)
    blocked_path.parent.mkdir(parents=True, exist_ok=True)
    if not blocked_path.exists():
        blocked_path.write_text("[]\n", encoding="utf-8")
        return []
    try:
        value = json.loads(blocked_path.read_text(encoding="utf-8"))
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError("Le contenu doit être une liste de chaînes")
        return value
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        print(f"AVERTISSEMENT: {blocked_path} invalide; liste vide utilisée: {exc}", flush=True)
        return []


def verify_password(password: str, password_hash: str, salt_hex: str) -> bool:
    """Vérifie un mot de passe en temps constant."""
    candidate = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        200_000,
    ).hex()
    return hmac.compare_digest(candidate, password_hash)


def create_session(user_id: int) -> str:
    """Crée une session aléatoire valable deux heures."""
    token = secrets.token_urlsafe(32)
    created_at = utc_now()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=2)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ?",
            (created_at,),
        )
        conn.execute(
            """
            INSERT INTO sessions (token, user_id, created_at, expires_at)
            VALUES (?, ?, ?, ?)
            """,
            (token, user_id, created_at, expires_at),
        )
        conn.commit()
    finally:
        conn.close()
    return token


async def require_user(request: Request) -> dict:
    """Exige un Bearer valide et renvoie l'utilisateur courant."""
    authorization = request.headers.get("authorization", "")
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=401,
            detail={"error": "Authentification requise.", "code": "UNAUTHORIZED"},
        )

    conn = connect()
    try:
        row = conn.execute(
            """
            SELECT u.id, u.username, u.role, u.display_name, u.active,
                   s.expires_at
            FROM sessions AS s
            JOIN users AS u ON u.id = s.user_id
            WHERE s.token = ?
            """,
            (token.strip(),),
        ).fetchone()
    finally:
        conn.close()

    if row is None or row["active"] != 1 or row["expires_at"] <= utc_now():
        raise HTTPException(
            status_code=401,
            detail={"error": "Session invalide ou expirée.", "code": "UNAUTHORIZED"},
        )
    return dict(row)


def require_role(role: str):
    """Construit une dépendance exigeant un rôle exact."""
    async def dependency(request: Request, user: dict = Depends(require_user)) -> dict:
        if user["role"] != role:
            source_ip = get_source_ip(request)
            write_security_event(
                "access_denied",
                user["username"],
                source_ip,
                success=False,
                reason="access_denied",
                route=str(request.url.path),
            )
            raise HTTPException(
                status_code=403,
                detail={"error": "Droits insuffisants.", "code": "FORBIDDEN"},
            )
        return user

    return dependency
