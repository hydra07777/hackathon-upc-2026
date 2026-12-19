"""Lance l'agent en boucle sur le journal du capteur.

Usage : python run_agent.py
Variables :
    SENTINELLE_SENSOR_LOG   journal du capteur (lecture)
    SENTINELLE_BLOCKED_FILE fichier de blocage (lecture + ecriture)
    SENTINELLE_DECISIONS    journal des decisions de l'agent
    SENTINELLE_INTERVAL_S   periode entre deux cycles
    SENTINELLE_NO_LLM       si "1", n'instancie pas la couche LLM
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sentinel_agent import Sentinel  # noqa: E402


def build_llm():
    """Instancie la couche LLM, ou None si indisponible.

    La couche LLM est OPTIONNELLE. Sans cle, sans provider, ou si elle est
    explicitement desactivee, l'agent fonctionne exactement pareil : les
    mesures, les seuils et les decisions restent deterministes.
    """
    if os.environ.get("SENTINELLE_NO_LLM") == "1":
        return None
    try:
        from llm import LLMGateway

        llm = LLMGateway()
    except Exception as exc:
        print(f"  couche LLM indisponible : {type(exc).__name__} : {exc}", flush=True)
        return None

    for warning in llm.config_warnings:
        print(f"  AVERTISSEMENT config : {warning}", flush=True)

    # Diagnostic : quels fournisseurs sont reellement disponibles.
    for statut in llm.status():
        etat = "disponible" if statut.get("available") else statut.get("reason", "?")
        print(f"  modele {statut.get('provider', '?'):10s} {statut.get('model', '?'):22s} {etat}",
              flush=True)

    return llm


def main() -> int:
    llm = build_llm()
    agent = Sentinel(llm=llm)

    print(f"Agent Sentinelle — surveillance continue", flush=True)
    print(f"  journal capteur  : {os.environ.get('SENTINELLE_SENSOR_LOG', '/shared/requests.jsonl')}",
          flush=True)
    print(f"  fichier blocage  : {os.environ.get('SENTINELLE_BLOCKED_FILE', '(defaut)')}",
          flush=True)
    print(f"  cycle toutes les {os.environ.get('SENTINELLE_INTERVAL_S', '2')}s", flush=True)
    print(f"  avis LLM         : {'actif' if llm else 'inactif'}", flush=True)
    print(flush=True)

    while True:
        result = agent.cycle()
        if result["lues"] or result["enquetes"] or result["bloquees"]:
            print(json.dumps(result, ensure_ascii=False), flush=True)
        time.sleep(float(os.environ.get("SENTINELLE_INTERVAL_S", "2")))


if __name__ == "__main__":
    raise SystemExit(main())
