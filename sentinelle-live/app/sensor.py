"""Capteur de requetes : journalise chaque requete dans un format lisible par un agent.

LECTURE SEULE. Ce middleware observe et ecrit, il ne bloque rien et ne modifie
jamais le comportement de l'application. L'app surveillable doit rester
exactement l'app d'origine.

Le journal produit est partage avec le conteneur de l'agent via un volume.
Chaque ligne est un JSON autonome : l'agent peut les lire en continu.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware

# Par defaut : un fichier dans le volume partage. Surchargeable par variable.
SENSOR_LOG = Path(
    os.environ.get("SENTINELLE_SENSOR_LOG", "/shared/requests.jsonl")
)

# Routes qui ne sont pas des requetes metier : on les note mais on les marque.
NOISE_PATHS = {"/health", "/integrity", "/docs", "/openapi.json", "/favicon.ico"}


class RequestSensor(BaseHTTPMiddleware):
    """Ecrit une ligne JSON par requete, apres la reponse."""

    async def dispatch(self, request: Request, call_next):
        started = time.monotonic()
        response = await call_next(request)
        elapsed_ms = round((time.monotonic() - started) * 1000, 1)

        entry = {
            "ts": round(time.time(), 3),
            "method": request.method,
            "path": request.url.path,
            "query": str(request.url.query) if request.url.query else None,
            "status": response.status_code,
            "duration_ms": elapsed_ms,
            # IP telle que l'app la voit : en-tete simule ou adresse cliente.
            "source_ip": request.headers.get("x-source-ip")
                         or (request.client.host if request.client else "unknown"),
            "user_agent": request.headers.get("user-agent", "")[:120],
            # Signale les requetes qui ne sont pas du metier bancaire.
            "noise": request.url.path in NOISE_PATHS,
            # Cookie de session present ? Utile pour detecter un rejeu.
            "has_session": "sentinelle_session" in request.headers.get("cookie", ""),
        }

        try:
            SENSOR_LOG.parent.mkdir(parents=True, exist_ok=True)
            with SENSOR_LOG.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            # Le capteur ne doit jamais casser l'application qu'il surveille.
            pass

        return response
