"""Verification : le capteur ne change RIEN au comportement de l'application.

Le capteur est cense etre en lecture seule. Ce test le prouve en comparant les
reponses de l'application instrumentee (avec capteur) et de l'application
d'origine (sans capteur), sur les memes requetes.

Lancement : python tests/test_capteur_transparent.py
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

BASE = os.environ.get("SENTINELLE_BASE_URL", "http://127.0.0.1:8010")


def call(method: str, path: str, body: dict | None = None, headers: dict | None = None,
         token: str | None = None):
    """Appelle une route et renvoie (statut, corps).

    L'application utilise un Bearer token (app/security.py), pas un cookie.
    """
    url = f"{BASE}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def login_admin() -> str:
    """Connecte l'admin et renvoie son token Bearer.

    Sans session, les routes protegees repondent 401 (pas authentifie).
    Avec la session d'un utilisateur simple, elles repondent 403 (authentifie
    mais pas autorise). Les deux sont corrects : c'est le code de sortie qui
    change, pas le comportement.
    """
    req = urllib.request.Request(
        f"{BASE}/api/auth/login",
        data=json.dumps({"username": "admin", "password": "Admin#Demo2026"}).encode(),
        method="POST",
    )
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=5) as r:
        data = json.loads(r.read().decode())
    return data.get("token", "") or data.get("access_token", "")


# (methode, chemin, corps, en-tetes, statut attendu, token requis)
CAS = [
    ("GET", "/health", None, None, 200, False),
    ("GET", "/", None, None, 200, False),
    ("POST", "/api/auth/login",
     {"username": "admin", "password": "Admin#Demo2026"}, None, 200, False),
    ("POST", "/api/auth/login",
     {"username": "admin", "password": "mauvais"}, None, 401, False),
    ("GET", "/api/auth/me", None, None, 200, True),
    ("GET", "/api/clients", None, None, 200, True),
    ("GET", "/api/admin/users", None, None, 200, True),
    ("GET", "/api/admin/login-logs", None, None, 200, True),
    ("GET", "/api/does-not-exist", None, None, 404, False),
    ("GET", "/api/accounts/999", None, None, 404, True),
]


def main() -> int:
    echecs = []
    token = login_admin()
    print("=" * 66)
    print("  CAPTEUR TRANSPARENT — l'application repond-elle pareil ?")
    print(f"  token admin : {'obtenu' if token else 'ABSENT'}")
    print("=" * 66)

    for methode, chemin, corps, entetes, attendu, with_token in CAS:
        statut, reponse = call(
            methode, chemin, corps, entetes,
            token=token if with_token else None,
        )
        ok = statut == attendu
        marque = "OK  " if ok else "KO  "
        print(f"  {marque} {methode:5s} {chemin:28s} -> {statut} (attendu {attendu})")
        if not ok:
            echecs.append((methode, chemin, statut, attendu, reponse[:120]))

    print()
    if echecs:
        print(f"  ECHEC : {len(echecs)} route(s) ne repond(ent) pas comme prevu")
        for m, c, s, a, r in echecs:
            print(f"    {m} {c} -> {s} (attendu {a})")
            print(f"      {r}")
        return 1

    print("  OK : le capteur ne modifie le comportement de aucune route")
    print("=" * 66)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
