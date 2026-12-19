"""Critères du jalon 1 qui peuvent s'exécuter sans navigateur.

1. `python start.py` répond sur /health.
2. La page d'accueil est servie avec le bandeau, et /health vaut ok.
3. Dépôt, retrait et virement modifient les soldes.
4. Un retrait supérieur au solde est refusé, sans changer le solde.
5. Le script du bandeau passe à « Indisponible » si /health échoue.
   Le passage visuel au rouge, serveur arrêté, reste une vérification manuelle.
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.main import app  # noqa: E402


@pytest.fixture()
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELLE_DB_PATH", str(tmp_path / "bank.db"))
    with TestClient(app) as client:
        login = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "Admin#Demo2026"},
            headers={"X-Source-IP": "10.0.0.5"},
        )
        assert login.status_code == 200
        client.headers.update({"Authorization": "Bearer " + login.json()["token"]})
        yield client


def _balance(api: TestClient, account_id: int) -> int:
    response = api.get(f"/api/accounts/{account_id}")
    assert response.status_code == 200
    return response.json()["balance_cents"]


def _post(api: TestClient, payload: dict):
    return api.post("/api/transactions", json=payload)


def test_health_contract(api: TestClient) -> None:
    response = api.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"status", "app_version", "timestamp"}
    assert body["status"] == "ok"
    assert body["app_version"] == "1.0.0"
    assert len(body["timestamp"]) == 20
    assert body["timestamp"].endswith("Z")


def test_home_page_exposes_the_status_banner(api: TestClient) -> None:
    page = api.get("/")
    assert page.status_code == 200
    assert "status-banner" in page.text
    assert "Vérification…" in page.text
    for path in ("/clients.html", "/account.html"):
        assert api.get(path).status_code == 200
        assert "status-banner" in api.get(path).text
    javascript = api.get("/static/js/app.js")
    stylesheet = api.get("/static/css/style.css")
    assert javascript.status_code == 200
    assert 'body.status === "ok"' in javascript.text
    assert "Indisponible" in javascript.text
    assert "3000" in javascript.text
    assert "AbortSignal.timeout" in javascript.text
    assert stylesheet.status_code == 200
    assert "transition" in stylesheet.text
    assert ".status-banner.is-ok" in stylesheet.text
    assert ".status-banner.is-down" in stylesheet.text


def test_seed_matches_jalon_1_shape(api: TestClient) -> None:
    clients = api.get("/api/clients")
    assert clients.status_code == 200
    listed = clients.json()
    assert 8 <= len(listed) <= 10
    detail = api.get("/api/clients/1")
    assert detail.status_code == 200
    amina = detail.json()
    assert amina["first_name"] == "Amina"
    assert amina["last_name"] == "Tshibangu"
    assert len(amina["accounts"]) == 2
    for client in listed:
        full = api.get(f"/api/clients/{client['id']}")
        assert full.status_code == 200
        accounts = full.json()["accounts"]
        assert 1 <= len(accounts) <= 2
        for account in accounts:
            assert account["currency"] == "USD"
            assert isinstance(account["balance_cents"], int)
            assert account["status"] in ("active", "inactive")
    assert _balance(api, 1) == 200_000
    assert _balance(api, 10) == 110_000
    history = api.get("/api/accounts/1/transactions")
    assert history.status_code == 200
    kinds = [row["type"] for row in history.json()]
    assert kinds == ["transfer", "withdrawal", "deposit"]
    assert history.json()[0]["created_at"].endswith("Z")


def test_deposit_withdrawal_and_transfer_update_balances(api: TestClient) -> None:
    source_before = _balance(api, 1)
    target_before = _balance(api, 2)
    deposit = _post(api, {"account_id": 1, "type": "deposit", "amount_cents": 12_500})
    assert deposit.status_code == 201
    assert _balance(api, 1) == source_before + 12_500
    withdrawal = _post(api, {"account_id": 1, "type": "withdrawal", "amount_cents": 2_500})
    assert withdrawal.status_code == 201
    assert _balance(api, 1) == source_before + 10_000
    transfer = _post(
        api,
        {
            "account_id": 1,
            "type": "transfer",
            "amount_cents": 3_000,
            "to_account_id": 2,
        },
    )
    assert transfer.status_code == 201
    body = transfer.json()
    assert body["transaction"]["type"] == "transfer"
    assert body["transaction"]["direction"] == "out"
    assert body["transaction"]["status"] == "completed"
    assert body["account"]["balance_cents"] == source_before + 7_000
    assert body["counterparty_account"]["balance_cents"] == target_before + 3_000
    assert _balance(api, 1) == source_before + 7_000
    assert _balance(api, 2) == target_before + 3_000
    incoming = api.get("/api/accounts/2/transactions").json()
    assert incoming[0]["direction"] == "in"
    assert incoming[0]["amount_cents"] == 3_000
    exact = _balance(api, 5)
    emptied = _post(api, {"account_id": 5, "type": "withdrawal", "amount_cents": exact})
    assert emptied.status_code == 201
    assert _balance(api, 5) == 0


def test_withdrawal_over_balance_is_refused(api: TestClient) -> None:
    before = _balance(api, 1)
    history_before = api.get("/api/accounts/1/transactions").json()
    response = _post(
        api,
        {"account_id": 1, "type": "withdrawal", "amount_cents": before + 1},
    )
    assert response.status_code == 409
    body = response.json()
    assert set(body) == {"error", "code"}
    assert body["code"] == "INSUFFICIENT_FUNDS"
    assert "insuffisant" in body["error"].lower()
    assert _balance(api, 1) == before
    assert api.get("/api/accounts/1/transactions").json() == history_before


def test_transfer_over_balance_does_not_change_either_account(api: TestClient) -> None:
    source_before = _balance(api, 1)
    target_before = _balance(api, 2)
    source_history = api.get("/api/accounts/1/transactions").json()
    target_history = api.get("/api/accounts/2/transactions").json()
    response = _post(
        api,
        {
            "account_id": 1,
            "type": "transfer",
            "amount_cents": source_before + 1,
            "to_account_id": 2,
        },
    )
    assert response.status_code == 409
    assert response.json()["code"] == "INSUFFICIENT_FUNDS"
    assert "insuffisant" in response.json()["error"].lower()
    assert _balance(api, 1) == source_before
    assert _balance(api, 2) == target_before
    assert api.get("/api/accounts/1/transactions").json() == source_history
    assert api.get("/api/accounts/2/transactions").json() == target_history


def test_inactive_missing_and_invalid_requests(api: TestClient) -> None:
    from app.db import connect

    before = _balance(api, 4)
    conn = connect()
    try:
        conn.execute("UPDATE accounts SET status = 'inactive' WHERE id = ?", (4,))
        conn.commit()
    finally:
        conn.close()
    inactive = _post(api, {"account_id": 4, "type": "deposit", "amount_cents": 100})
    assert inactive.status_code == 409
    assert inactive.json()["code"] == "ACCOUNT_INACTIVE"
    assert "inactif" in inactive.json()["error"].lower()
    assert _balance(api, 4) == before

    missing_account = api.get("/api/accounts/99999")
    assert missing_account.status_code == 404
    assert missing_account.json()["code"] == "ACCOUNT_NOT_FOUND"
    missing_client = api.get("/api/clients/99999")
    assert missing_client.status_code == 404
    assert missing_client.json()["code"] == "CLIENT_NOT_FOUND"
    source_before = _balance(api, 1)
    missing_target = _post(
        api,
        {"account_id": 1, "type": "transfer", "amount_cents": 100, "to_account_id": 99999},
    )
    assert missing_target.status_code == 404
    assert missing_target.json()["code"] == "COUNTERPARTY_NOT_FOUND"
    assert _balance(api, 1) == source_before

    refused = [
        {"account_id": 1, "type": "deposit", "amount_cents": 0},
        {"account_id": 1, "type": "withdrawal", "amount_cents": -5},
        {"account_id": 1, "type": "transfer", "amount_cents": 100},
        {"account_id": 1, "type": "transfer", "amount_cents": 100, "to_account_id": 1},
        {"account_id": 1, "type": "deposit", "amount_cents": 100, "to_account_id": 2},
        {"account_id": 1, "type": "nope", "amount_cents": 100},
    ]
    for payload in refused:
        response = _post(api, payload)
        assert response.status_code == 422
        assert set(response.json()) == {"error", "code"}
        assert response.json()["code"] == "INVALID_REQUEST"
    assert api.get("/api/clients/1%20OR%201=1").status_code == 422


def test_existing_database_is_not_reset(api: TestClient) -> None:
    from app.db import init_database

    before = _balance(api, 1)
    created = _post(api, {"account_id": 1, "type": "deposit", "amount_cents": 100})
    assert created.status_code == 201
    init_database()
    assert _balance(api, 1) == before + 100
    assert len(api.get("/api/clients").json()) == 9


def _wait_http(port: int, path: str, log_path: Path, timeout: float = 20.0) -> tuple[int, bytes]:
    deadline = time.time() + timeout
    url = f"http://127.0.0.1:{port}{path}"
    last_error = "aucune réponse"
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                return response.status, response.read()
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last_error = str(exc)
            time.sleep(0.25)
    log_text = ""
    if log_path.exists():
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
    raise AssertionError(f"{url} injoignable : {last_error}\n{log_text}")


def test_start_py_launches_and_serves_home(tmp_path: Path) -> None:
    port = 8765
    log_path = tmp_path / "server.log"
    env = os.environ.copy()
    env["SENTINELLE_DB_PATH"] = str(tmp_path / "bank.db")
    env["SENTINELLE_PORT"] = str(port)
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONUTF8"] = "1"
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [sys.executable, str(ROOT / "start.py")],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            status, raw = _wait_http(port, "/health", log_path)
            assert status == 200
            body = json.loads(raw.decode("utf-8"))
            assert body["status"] == "ok"
            assert body["app_version"] == "1.0.0"
            page_status, page = _wait_http(port, "/", log_path)
            assert page_status == 200
            assert b"status-banner" in page
            assert (tmp_path / "bank.db").is_file()
        finally:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
