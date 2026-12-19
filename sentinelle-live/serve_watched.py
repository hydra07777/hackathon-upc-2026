"""Demarrage du conteneur applicatif : l'app d'origine + le capteur.

On n'importe PAS `app.main` directement : on construit une instance FastAPI
qui reprend l'app d'origine et lui ajoute le middleware capteur. L'application
reste fonctionnellement identique ; elle est seulement observee.

L'ecoute se fait sur 0.0.0.0 pour etre joignable depuis le conteneur de l'agent
(l'app d'origine ecoute sur 127.0.0.1, invisible depuis l'exterieur).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

import uvicorn  # noqa: E402

from app.main import app as original_app  # noqa: E402
from app.sensor import RequestSensor  # noqa: E402

# Le capteur s'ajoute apres coup : il ne change aucune route.
original_app.add_middleware(RequestSensor)

# `X-Forwarded-For` n'est pas utilise : on garde l'IP reelle de la connexion.
if __name__ == "__main__":
    port = int(os.environ.get("SENTINELLE_PORT", "8000"))
    print(f"Sentinelle Bakila (surveillee) — 0.0.0.0:{port}", flush=True)
    uvicorn.run(original_app, host="0.0.0.0", port=port, log_level="warning")
