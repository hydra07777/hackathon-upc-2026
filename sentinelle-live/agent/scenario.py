"""Scenario de bout en bout : attaque reelle -> detection -> enquete -> blocage.

Un seul processus, un etat propre au depart. C'est la preuve que la boucle
fonctionne sur une vraie application, avec de vraies routes et de vraies
vulnerabilites.

Usage : python agent/scenario.py [cible]
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import attacks  # noqa: E402
from sentinel_agent import Sentinel  # noqa: E402

TARGET = sys.argv[1] if len(sys.argv) > 1 else os.environ.get(
    "SENTINELLE_TARGET", "http://127.0.0.1:8010"
)


def reset_state() -> None:
    """Repart d'un etat neuf : journal vide, aucune IP bloquee."""
    from sentinel_agent import BLOCKED_FILE, DECISIONS_LOG, SENSOR_LOG

    for p in (SENSOR_LOG, DECISIONS_LOG):
        try:
            p.unlink()
        except OSError:
            pass
    BLOCKED_FILE.parent.mkdir(parents=True, exist_ok=True)
    BLOCKED_FILE.write_text("[]", encoding="utf-8")


def try_login(ip: str) -> int:
    req = urllib.request.Request(
        f"{TARGET}/api/auth/login",
        data=json.dumps({"username": "admin", "password": "Admin#Demo2026"}).encode(),
        headers={"Content-Type": "application/json", "X-Source-IP": ip},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, TimeoutError):
        return 0


def show(inv: dict) -> None:
    print(f"\n  ENQUETE {inv['kind']} sur {inv['ip']}  (gravite {inv['severity']})")
    for q in inv["questions"]:
        mark = "SUSPECT  " if q["suspect"] else "rassurant"
        print(f"    [{mark}] {q['question']}")
        print(f"                reponse : {q['reponse']}")
        print(f"                -> {q['interpretation']}")
    print(f"    VERDICT : {inv['verdict']}")


def main() -> int:
    attacks.BASE = TARGET
    reset_state()

    print("=" * 72)
    print("  SENTINELLE LIVE — scenario complet sur une application reelle")
    print("=" * 72)
    print(f"  cible : {TARGET}")

    print("\n  AVANT : aucune protection active")
    print(f"    IP malveillante 10.9.9.9 -> {try_login('10.9.9.9')}")

    print("\n" + "=" * 72)
    print("  1. ATTAQUE — brute-force sur /api/auth/login")
    print("=" * 72)
    result = attacks.brute_force(log=lambda m: print("  " + m))
    print(f"\n  tentatives : {result['tentatives']}")
    print(f"  compte compromis : {result['compromis']}")
    if result["compromis"]:
        print("  -> l'application n'a bloque personne : aucune protection")
        print(f"     mot de passe trouve : {result['detail']['password']}")

    print("\n" + "=" * 72)
    print("  2. AGENT — lit le capteur, enquête, décide, agit")
    print("=" * 72)
    agent = Sentinel()
    cycle = agent.cycle()
    print(f"  requetes lues : {cycle['lues']}")
    print(f"  enquetes ouvertes : {len(cycle['enquetes'])}")
    print(f"  IP bloquees : {cycle['bloquees'] or 'aucune'}")
    for inv in cycle["enquetes"]:
        show(inv)

    print("\n" + "=" * 72)
    print("  3. VERIFICATION — l'application applique-t-elle le blocage ?")
    print("=" * 72)
    time.sleep(0.3)
    blocked_code = try_login("10.9.9.9")
    legit_code = try_login("10.0.0.5")
    print(f"    IP malveillante 10.9.9.9 -> {blocked_code}  (attendu 403)")
    print(f"    IP legitime     10.0.0.5 -> {legit_code}  (attendu 200)")

    print("\n" + "=" * 72)
    if blocked_code == 403 and legit_code == 200:
        print("  RESULTAT : OK — l'attaque est bloquee, le trafic legitime passe")
        print("=" * 72)
        return 0
    print(f"  RESULTAT : ECHEC (bloquee={blocked_code}, legitime={legit_code})")
    print("=" * 72)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
