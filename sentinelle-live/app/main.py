"""Application FastAPI : routes bancaires, santé, et pages statiques."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app import APP_VERSION
from app.db import db_path, init_database
from app.routes_bank import router as bank_router
from app.routes_health import router as health_router
from app.routes_auth import router as auth_router
from app.routes_admin import router as admin_router
from app.security import get_source_ip, load_blocked_ips
from app.logging_json import write_security_event

PROJECT_ROOT = Path(__file__).resolve().parents[1]
STATIC_DIR = PROJECT_ROOT / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Prépare la base au démarrage, sans écraser des données déjà présentes."""
    init_database()
    load_blocked_ips(PROJECT_ROOT)
    print(f"Base SQLite prête : {db_path()}", flush=True)
    yield


app = FastAPI(
    title="Sentinelle Bakila",
    description="Application bancaire fictive pour la simulation Sentinelle. Aucun paiement réel.",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.include_router(health_router)
app.include_router(bank_router)
app.include_router(auth_router)
app.include_router(admin_router)


@app.middleware("http")
async def block_source_ip(request: Request, call_next):
    """Applique la liste noire sur chaque route, sauf /health et /integrity."""
    path = request.url.path
    if path not in ("/health", "/integrity") and path != "/api/auth/login":
        source_ip = get_source_ip(request)
        if source_ip in load_blocked_ips(PROJECT_ROOT):
            write_security_event(
                "request_blocked",
                None,
                source_ip,
                success=False,
                reason="ip_blocked",
                route=path,
            )
            return JSONResponse(
                status_code=403,
                content={"error": "IP bloquée", "code": "IP_BLOCKED"},
            )
    return await call_next(request)


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})


@app.get("/clients.html", include_in_schema=False)
def clients_page() -> FileResponse:
    return FileResponse(STATIC_DIR / "clients.html", headers={"Cache-Control": "no-cache"})


@app.get("/account.html", include_in_schema=False)
def account_page() -> FileResponse:
    return FileResponse(STATIC_DIR / "account.html", headers={"Cache-Control": "no-cache"})


@app.get("/login.html", include_in_schema=False)
def login_page() -> FileResponse:
    return FileResponse(STATIC_DIR / "login.html", headers={"Cache-Control": "no-cache"})


@app.get("/admin.html", include_in_schema=False)
def admin_page() -> FileResponse:
    return FileResponse(STATIC_DIR / "admin.html", headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.exception_handler(HTTPException)
async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    """Force le format d'erreur de la spec, sans enveloppe `detail`."""
    detail = exc.detail
    if isinstance(detail, dict) and "error" in detail and "code" in detail:
        content = {"error": str(detail["error"]), "code": str(detail["code"])}
    elif exc.status_code == 404:
        content = {"error": "Ressource introuvable.", "code": "NOT_FOUND"}
    else:
        content = {"error": str(detail), "code": "HTTP_ERROR"}
    return JSONResponse(status_code=exc.status_code, content=content)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """Transforme les erreurs Pydantic en message unique."""
    parts: list[str] = []
    for err in exc.errors():
        location = [str(item) for item in err.get("loc", []) if item != "body"]
        field = ".".join(location) if location else "requête"
        message = str(err.get("msg", "valeur invalide"))
        prefix = "Value error, "
        if message.startswith(prefix):
            message = message[len(prefix):]
        parts.append(f"{field} : {message}")
    text = "Requête invalide. " + " ".join(parts) if parts else "Requête invalide."
    return JSONResponse(
        status_code=422,
        content={"error": text, "code": "INVALID_REQUEST"},
    )
