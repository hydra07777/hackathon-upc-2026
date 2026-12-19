"""Calcul déterministe des empreintes et vérification de l'intégrité."""

import hashlib
import json
import sqlite3
from pathlib import Path

from app.db import db_path
from app.schema import schema_signature


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def app_files_sha256(project_root: Path) -> str:
    """Combine les chemins triés et contenus, hors __pycache__ et fichiers .pyc."""
    digest = hashlib.sha256()
    files: list[tuple[str, Path]] = []
    for directory_name in ("app", "static"):
        directory = project_root / directory_name
        if not directory.is_dir():
            continue
        for path in directory.rglob("*"):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix.lower() == ".pyc":
                continue
            relative = path.relative_to(project_root).as_posix()
            files.append((relative, path))

    for relative, path in sorted(files, key=lambda item: item[0]):
        content = path.read_bytes()
        relative_bytes = relative.encode("utf-8")
        digest.update(len(relative_bytes).to_bytes(4, "big"))
        digest.update(relative_bytes)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


def inspect_database(path: Path) -> tuple[bool, str | None]:
    """Vérifie SQLite sans exposer les erreurs de lecture sous forme d'exception."""
    db_sha = sha256_file(path) if path.is_file() else ""
    if not path.is_file():
        return False, db_sha

    conn = None
    try:
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        row = conn.execute("PRAGMA integrity_check").fetchone()
        if row is None or str(row[0]) != "ok":
            return False, db_sha
        return True, db_sha
    except (sqlite3.DatabaseError, sqlite3.Error, OSError):
        return False, db_sha
    finally:
        if conn is not None:
            conn.close()


def current_schema_signature(path: Path) -> str | None:
    """Retourne la signature du schéma actuel, ou None si la base est illisible."""
    conn = None
    try:
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        return schema_signature(conn)
    except (sqlite3.DatabaseError, sqlite3.Error, OSError):
        return None
    finally:
        if conn is not None:
            conn.close()


def integrity_report(project_root: Path) -> dict:
    """Construit le rapport HTTP sans risque d'exception métier."""
    manifest_path = project_root / "reference" / "manifest.json"
    current_app_sha = app_files_sha256(project_root)
    database_path = db_path()
    db_ok, db_sha = inspect_database(database_path)

    if not manifest_path.is_file():
        return {
            "db_sha256": db_sha,
            "app_files_sha256": current_app_sha,
            "reference_sha256": "",
            "app_files_match": False,
            "db_schema_match": False,
            "db_integrity_ok": False,
            "matches_reference": False,
            "warning": "reference_missing",
        }

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {
            "db_sha256": db_sha,
            "app_files_sha256": current_app_sha,
            "reference_sha256": "",
            "app_files_match": False,
            "db_schema_match": False,
            "db_integrity_ok": False,
            "matches_reference": False,
            "warning": "reference_missing",
        }

    reference_sha = str(manifest.get("db_sha256", ""))
    app_files_match = (
        bool(manifest.get("app_files_sha256"))
        and current_app_sha == manifest["app_files_sha256"]
    )

    db_schema_match = False
    if db_ok:
        current_schema = current_schema_signature(database_path)
        db_schema_match = (
            current_schema is not None
            and bool(manifest.get("schema_signature"))
            and current_schema == manifest["schema_signature"]
        )

    matches_reference = app_files_match and db_schema_match and db_ok
    return {
        "db_sha256": db_sha,
        "app_files_sha256": current_app_sha,
        "reference_sha256": reference_sha,
        "app_files_match": app_files_match,
        "db_schema_match": db_schema_match,
        "db_integrity_ok": db_ok,
        "matches_reference": matches_reference,
    }
