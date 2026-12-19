"""Tests du jalon 3 : authentification, droits et blocage d'IP."""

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


def login(client: TestClient, username: str, password: str, source_ip: str = "10.0.0.5"):
    return client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
        headers={"X-Source-IP": source_ip},
    )


def prepare_fixture(tmp_path: Path, monkeypatch) -> tuple[TestClient, Path]:
    database_path = tmp_path / "bank.db"
    run_init(database_path)
    monkeypatch.setenv("SENTINELLE_DB_PATH", str(database_path))
    blocked_path = ROOT / "data" / "blocked_ips.json"
    blocked_path.parent.mkdir(parents=True, exist_ok=True)
    blocked_path.write_text("[]\n", encoding="utf-8")
    client = TestClient(app)
    client.__enter__()
    return client, database_path


def test_agent_and_admin_roles_and_missing_token(tmp_path: Path, monkeypatch) -> None:
    client, _ = prepare_fixture(tmp_path, monkeypatch)
    try:
        missing = client.get("/api/clients")
        assert missing.status_code == 401
        assert missing.json()["code"] == "UNAUTHORIZED"

        agent = login(client, "agent_physique", "Agent#Demo2026", "10.0.0.12")
        assert agent.status_code == 200
        agent_token = agent.json()["token"]
        headers = {"Authorization": "Bearer " + agent_token, "X-Source-IP": "10.0.0.12"}

        assert client.get("/api/clients", headers=headers).status_code == 200
        before = client.get("/api/accounts/1", headers=headers).json()["balance_cents"]
        created = client.post(
            "/api/transactions",
            headers=headers,
            json={"account_id": 1, "type": "deposit", "amount_cents": 100},
        )
        assert created.status_code == 201
        assert client.get("/api/accounts/1", headers=headers).json()["balance_cents"] == before + 100

        users = client.get("/api/admin/users", headers=headers)
        logs = client.get("/api/admin/login-logs", headers=headers)
        assert users.status_code == 403
        assert users.json() == {"error": "Droits insuffisants.", "code": "FORBIDDEN"}
        assert logs.status_code == 403

        admin = login(client, "admin", "Admin#Demo2026", "10.0.0.5")
        assert admin.status_code == 200
        admin_headers = {"Authorization": "Bearer " + admin.json()["token"], "X-Source-IP": "10.0.0.5"}
        assert client.get("/api/admin/users", headers=admin_headers).status_code == 200
        assert client.get("/api/admin/login-logs", headers=admin_headers).status_code == 200
    finally:
        client.__exit__(None, None, None)


def test_bad_credentials_are_identical_and_logged(tmp_path: Path, monkeypatch) -> None:
    client, _ = prepare_fixture(tmp_path, monkeypatch)
    try:
        bad_password = login(client, "admin", "WrongPassword", "10.0.0.12")
        unknown = login(client, "inconnu", "Anything", "10.0.0.12")
        assert bad_password.status_code == 401
        assert unknown.status_code == 401
        assert bad_password.json() == {"error": "Identifiants invalides", "code": "BAD_CREDENTIALS"}
        assert unknown.json() == bad_password.json()

        lines = (ROOT / "logs" / "auth.log.jsonl").read_text(encoding="utf-8").splitlines()
        entries = [__import__("json").loads(line) for line in lines if line]
        bad = [entry for entry in entries if entry["username"] == "admin" and entry["reason"] == "bad_password"]
        unknown_entry = [entry for entry in entries if entry["username"] == "inconnu" and entry["reason"] == "unknown_user"]
        assert bad
        assert unknown_entry
        assert bad[-1]["source_ip"] == "10.0.0.12"
        assert unknown_entry[-1]["source_ip"] == "10.0.0.12"
    finally:
        client.__exit__(None, None, None)


def test_blocked_ip(tmp_path: Path, monkeypatch) -> None:
    client, _ = prepare_fixture(tmp_path, monkeypatch)
    blocked_path = ROOT / "data" / "blocked_ips.json"
    try:
        blocked_path.write_text('["10.0.0.12"]\n', encoding="utf-8")
        blocked = client.get("/api/clients", headers={"X-Source-IP": "10.0.0.12"})
        assert blocked.status_code == 403
        assert blocked.json() == {"error": "IP bloquée", "code": "IP_BLOCKED"}

        blocked_login = login(client, "admin", "Admin#Demo2026", "10.0.0.12")
        assert blocked_login.status_code == 403
        assert blocked_login.json() == {"error": "IP bloquée", "code": "IP_BLOCKED"}

        admin = login(client, "admin", "Admin#Demo2026", "10.0.0.5")
        assert admin.status_code == 200
        assert client.get("/health", headers={"X-Source-IP": "10.0.0.12"}).status_code == 200
        assert client.get("/integrity", headers={"X-Source-IP": "10.0.0.12"}).status_code == 200
    finally:
        blocked_path.write_text("[]\n", encoding="utf-8")
        client.__exit__(None, None, None)


def test_no_plain_password_and_fixed_users(tmp_path: Path, monkeypatch) -> None:
    database_path = tmp_path / "bank.db"
    run_init(database_path)
    first = sqlite3.connect(database_path)
    try:
        users_first = first.execute(
            "SELECT id, username, password_hash, salt, role, display_name, active "
            "FROM users ORDER BY id"
        ).fetchall()
        assert all(password not in str(row) for password in ("Agent#Demo2026", "Admin#Demo2026") for row in users_first)
    finally:
        first.close()

    run_init(database_path)
    second = sqlite3.connect(database_path)
    try:
        users_second = second.execute(
            "SELECT id, username, password_hash, salt, role, display_name, active "
            "FROM users ORDER BY id"
        ).fetchall()
        assert users_first == users_second
    finally:
        second.close()

    log_path = ROOT / "logs" / "auth.log.jsonl"
    if log_path.exists():
        log_text = log_path.read_text(encoding="utf-8")
        assert "Agent#Demo2026" not in log_text
        assert "Admin#Demo2026" not in log_text


def test_integrity_true_after_reference_regeneration(monkeypatch) -> None:
    monkeypatch.delenv("SENTINELLE_DB_PATH", raising=False)
    blocked_path = ROOT / "data" / "blocked_ips.json"
    blocked_path.parent.mkdir(parents=True, exist_ok=True)
    blocked_path.write_text("[]\n", encoding="utf-8")
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "init_db.py")],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "make_reference.py")],
        cwd=ROOT,
        check=True,
    )
    with TestClient(app) as client:
        report = client.get("/integrity")
        assert report.status_code == 200
        assert report.json()["app_files_match"] is True
        assert report.json()["db_schema_match"] is True
        assert report.json()["db_integrity_ok"] is True
        assert report.json()["matches_reference"] is True
