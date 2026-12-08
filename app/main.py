from __future__ import annotations

from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.audit import record_audit
from app.config import settings
from app.database import close_mongo_client, get_database
from app.deps import WebAuthRedirect
from app.migrations import run_migrations
from app.models import new_uuid, utcnow
from app.routes_api import router as api_router
from app.routes_web import router as web_router
from app.security import hash_password
from app.storage import ensure_storage_root

templates = Jinja2Templates(directory="app/templates")


def bootstrap_runtime_state() -> None:
    """Run MongoDB migrations, ensure storage fallback root, and seed optional admin user."""
    ensure_storage_root()
    db = get_database()
    run_migrations(db)

    if settings.admin_password:
        admin_email = settings.admin_email.strip().lower()
        if db["users"].find_one({"email": admin_email}) is None:
            admin_id = new_uuid()
            db["users"].insert_one(
                {
                    "_id": admin_id,
                    "email": admin_email,
                    "full_name": "TrustVault Admin",
                    "password_hash": hash_password(settings.admin_password),
                    "role": "admin",
                    "created_at": utcnow(),
                }
            )
            record_audit(
                db,
                actor_id=admin_id,
                actor_email=admin_email,
                action="REGISTER",
                details={"role": "admin", "source": "bootstrap"},
            )


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        bootstrap_runtime_state()
        yield
        close_mongo_client()

    application = FastAPI(
        title=settings.app_name,
        docs_url="/api/docs",
        redoc_url=None,
        lifespan=lifespan,
    )

    application.mount("/static", StaticFiles(directory="app/static"), name="static")

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if not request.url.path.endswith("/view") and not request.url.path.endswith("/download"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; frame-src 'self'; frame-ancestors 'self'; form-action 'self'",
            )
        return response

    @application.exception_handler(WebAuthRedirect)
    async def handle_web_auth_redirect(_request: Request, exc: WebAuthRedirect):
        return RedirectResponse(
            url=f"/login?next={quote(exc.next_url)}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    @application.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException):
        if request.url.path.startswith("/api/") or "application/json" in request.headers.get("accept", ""):
            return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
        return templates.TemplateResponse(
            request,
            "error.html",
            {"status_code": exc.status_code, "detail": exc.detail},
            status_code=exc.status_code,
        )

    application.include_router(api_router)
    application.include_router(web_router)
    return application


app = create_app()
