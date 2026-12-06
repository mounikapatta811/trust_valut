from __future__ import annotations

from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import select

from app.audit import record_audit
from app.config import settings
from app.database import Base, SessionLocal, engine
from app.deps import WebAuthRedirect
from app.models import AuditChainHead, User
from app.routes_api import router as api_router
from app.routes_web import router as web_router
from app.security import hash_password
from app.storage import ensure_storage_root

templates = Jinja2Templates(directory="app/templates")


def bootstrap_runtime_state() -> None:
    """Ensure storage dir, chain head, and optional admin seed exist at startup."""
    ensure_storage_root()
    with SessionLocal() as db:
        head = db.execute(select(AuditChainHead).where(AuditChainHead.id == 1)).scalar_one_or_none()
        if head is None:
            db.add(AuditChainHead(id=1, last_seq=0, last_hash="0" * 64))
            db.flush()

        if settings.admin_password:
            admin_email = settings.admin_email.strip().lower()
            existing = db.execute(select(User).where(User.email == admin_email)).scalar_one_or_none()
            if existing is None:
                admin = User(
                    email=admin_email,
                    full_name="TrustVault Admin",
                    password_hash=hash_password(settings.admin_password),
                    role="admin",
                )
                db.add(admin)
                db.flush()
                record_audit(
                    db,
                    actor_id=admin.id,
                    actor_email=admin.email,
                    action="REGISTER",
                    details={"role": "admin", "source": "bootstrap"},
                )
        db.commit()


def create_app(*, init_db_tables: bool = False) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if init_db_tables:
            Base.metadata.create_all(bind=engine)
        bootstrap_runtime_state()
        yield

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
