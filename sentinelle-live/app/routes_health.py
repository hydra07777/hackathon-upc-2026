"""État de santé et intégrité de l'application."""

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app import APP_VERSION
from app.db import utc_now
from app.integrity import integrity_report
from app.models import HealthOut
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthOut)
def health() -> HealthOut:
    """Indique que le processus répond. Le bandeau front s'appuie sur status == ok."""
    return HealthOut(status="ok", app_version=APP_VERSION, timestamp=utc_now())


@router.get("/integrity")
def integrity() -> JSONResponse:
    """Rapporte l'intégrité sans exposer les erreurs SQLite."""
    report = integrity_report(PROJECT_ROOT)
    report["app_version"] = APP_VERSION
    report["timestamp"] = utc_now()
    return JSONResponse(status_code=200, content=report)
