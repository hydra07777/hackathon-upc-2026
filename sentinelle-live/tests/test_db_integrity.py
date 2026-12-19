"""Tests automatisables du jalon 2."""

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.main import app
from app.integrity import app_files_sha256
from app.schema import schema_signature


def dump_database(path: Path) -> dict:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        result = {}
        tables = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        ).fetchall()
        for row in tables:
            name = row["name"]
            escaped = name.replace('"', '""')
            columns = conn.execute(f'PRAGMA table_info("{escaped}")').fetchall()
            column_names = [column["name"] for column in columns]
            order_by = ", ".join(
                f'"{column}"' for column in column_names
            )
            rows = conn.execute(
                f'SELECT * FROM "{escaped}" ORDER BY {order_by}'
            ).fetchall()
            result[name] = [tuple(item) for item in rows]
        return result
    finally:
        conn.close()


def run_init(database_path: Path) -> None:
    env = os.environ.copy()
    env["SENTINELLE_DB_PATH"] = str(database_path)
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "init_db.py")],
        cwd=ROOT,
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def write_manifest(project_root: Path, database_path: Path) -> dict:
    conn = sqlite3.connect(database_path)
    conn.row_factory = sqlite3.Row
    try:
        schema_sha = schema_signature(conn)
    finally:
        conn.close()

    import hashlib
    digest = hashlib.sha256()
    with database_path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    db_sha = digest.hexdigest()

    manifest = {
        "db_sha256": db_sha,
        "schema_signature": schema_sha,
        "app_files_sha256": app_files_sha256(project_root),
        "app_version": "1.0.0",
        "created_at": "2026-12-19T00:00:00Z",
    }
    reference_dir = project_root / "reference"
    reference_dir.mkdir(parents=True, exist_ok=True)
    (reference_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def test_init_db_twice_has_identical_content(tmp_path: Path) -> None:
    database_path = tmp_path / "bank.db"
    run_init(database_path)
    first = dump_database(database_path)
    run_init(database_path)
    second = dump_database(database_path)
    assert first == second


def test_integrity_is_true_sane_and_after_transaction(tmp_path: Path, monkeypatch) -> None:
    database_path = tmp_path / "bank.db"
    run_init(database_path)

    project_copy = tmp_path / "project"
    (project_copy / "app").mkdir(parents=True)
    (project_copy / "static").mkdir(parents=True)
    for source in (ROOT / "app").rglob("*"):
        if source.is_file() and "__pycache__" not in source.parts and source.suffix != ".pyc":
            destination = project_copy / "app" / source.relative_to(ROOT / "app")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())
    for source in (ROOT / "static").rglob("*"):
        if source.is_file():
            destination = project_copy / "static" / source.relative_to(ROOT / "static")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())

    write_manifest(project_copy, database_path)
    monkeypatch.setenv("SENTINELLE_DB_PATH", str(database_path))
    import app.routes_health as routes_health
    monkeypatch.setattr(routes_health, "PROJECT_ROOT", project_copy)

    with TestClient(app) as client:
        login = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "Admin#Demo2026"},
            headers={"X-Source-IP": "10.0.0.5"},
        )
        assert login.status_code == 200
        client.headers.update({"Authorization": "Bearer " + login.json()["token"]})
        sane = client.get("/integrity")
        assert sane.status_code == 200
        assert sane.json()["app_files_match"] is True
        assert sane.json()["db_schema_match"] is True
        assert sane.json()["db_integrity_ok"] is True
        assert sane.json()["matches_reference"] is True

        balance = client.get("/api/accounts/1").json()["balance_cents"]
        transaction = client.post(
            "/api/transactions",
            json={"account_id": 1, "type": "deposit", "amount_cents": 100},
        )
        assert transaction.status_code == 201
        assert client.get("/api/accounts/1").json()["balance_cents"] == balance + 100

        after = client.get("/integrity")
        assert after.status_code == 200
        assert after.json()["matches_reference"] is True


def test_app_file_modification_breaks_app_files_match(tmp_path: Path, monkeypatch) -> None:
    database_path = tmp_path / "bank.db"
    run_init(database_path)

    project_copy = tmp_path / "project"
    (project_copy / "app").mkdir(parents=True)
    (project_copy / "static").mkdir(parents=True)
    for source in (ROOT / "app").rglob("*"):
        if source.is_file() and "__pycache__" not in source.parts and source.suffix != ".pyc":
            destination = project_copy / "app" / source.relative_to(ROOT / "app")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())
    for source in (ROOT / "static").rglob("*"):
        if source.is_file():
            destination = project_copy / "static" / source.relative_to(ROOT / "static")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(source.read_bytes())

    write_manifest(project_copy, database_path)
    (project_copy / "app" / "db.py").write_text(
        "# fichier volontairement modifié\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("SENTINELLE_DB_PATH", str(database_path))
    import app.routes_health as routes_health
    monkeypatch.setattr(routes_health, "PROJECT_ROOT", project_copy)

    with TestClient(app) as client:
        report = client.get("/integrity")
        assert report.status_code == 200
        assert report.json()["app_files_match"] is False
        assert report.json()["matches_reference"] is False


def test_random_bytes_database_is_reported_not_crashing(tmp_path: Path, monkeypatch) -> None:
    database_path = tmp_path / "bank.db"
    run_init(database_path)
    monkeypatch.setenv("SENTINELLE_DB_PATH", str(database_path))

    with TestClient(app) as client:
        database_path.write_bytes(b"NOT_A_SQLITE_DATABASE_" * 64)
        report = client.get("/integrity")
        assert report.status_code == 200
        body = report.json()
        assert body["db_integrity_ok"] is False
        assert body["db_schema_match"] is False
        assert body["matches_reference"] is False
