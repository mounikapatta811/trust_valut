from __future__ import annotations

from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pymongo import DESCENDING
from pymongo.database import Database

from app.audit import verify_audit_chain
from app.authz import get_active_document_or_404, require_can_view
from app.config import settings
from app.database import get_db
from app.deps import AuthContext, get_optional_auth, require_web_auth
from app.models import Document, User
from app.security import SESSION_COOKIE_NAME, client_ip, verify_csrf_for_form
from app.services import (
    authenticate_user,
    get_document_shares,
    list_audit_logs_for_user,
    list_user_documents,
    logout_session,
    prepare_download_response,
    prepare_view_response,
    register_user,
    resolve_share_token_for_user,
    revoke_share,
    share_document,
    soft_delete_document,
    upload_document,
)

templates = Jinja2Templates(directory="app/templates")
router = APIRouter(tags=["web"])


def _safe_next_url(next_url: str | None) -> str:
    if not next_url or not next_url.startswith("/") or next_url.startswith("//"):
        return "/documents"
    return next_url


def _format_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} KB"
    return f"{num / (1024 * 1024):.2f} MB"


templates.env.filters["format_bytes"] = _format_bytes


@router.get("/", response_class=HTMLResponse)
def home(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth is not None:
        return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request, "landing.html", {"app_name": settings.app_name})


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request, auth: AuthContext | None = Depends(get_optional_auth)):
    if auth is not None:
        return RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request, "register.html", {"error": None, "email": "", "full_name": ""})


@router.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    email: str = Form(...),
    full_name: str = Form(...),
    password: str = Form(...),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    try:
        register_user(db, email=email, full_name=full_name, password=password, ip=client_ip(request))
        _, raw_token, _ = authenticate_user(db, request, email=email, password=password)
    except HTTPException as exc:
        return templates.TemplateResponse(
            request,
            "register.html",
            {
                "error": exc.detail,
                "email": email,
                "full_name": full_name,
                "already_exists": exc.status_code == status.HTTP_409_CONFLICT,
            },
            status_code=exc.status_code,
        )

    resp = RedirectResponse(url="/documents", status_code=status.HTTP_303_SEE_OTHER)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return resp


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    next: str | None = Query(default=None),
    email: str | None = Query(default=None),
    auth: AuthContext | None = Depends(get_optional_auth),
):
    if auth is not None:
        return RedirectResponse(url=_safe_next_url(next), status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request, "login.html", {"error": None, "email": email or "", "next": next or ""})


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    next: str | None = Form(default=None),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    try:
        _, raw_token, _ = authenticate_user(db, request, email=email, password=password)
    except HTTPException as exc:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": exc.detail, "email": email, "next": next or ""},
            status_code=exc.status_code,
        )

    resp = RedirectResponse(url=_safe_next_url(next), status_code=status.HTTP_303_SEE_OTHER)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return resp


@router.post("/logout")
def logout_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    logout_session(db, auth.session, auth.user, request)
    resp = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@router.get("/documents", response_class=HTMLResponse)
def my_documents_page(
    request: Request,
    flash: str | None = Query(default=None),
    error: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    docs = list_user_documents(db, auth.user)
    return templates.TemplateResponse(
        request,
        "documents.html",
        {
            "user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "owned": docs["owned"],
            "shared": docs["shared"],
            "flash": flash,
            "error": error,
            "max_upload_mb": settings.max_upload_bytes // (1024 * 1024),
        },
    )


@router.post("/documents/upload")
async def upload_document_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    title: str = Form(default=""),
    file: UploadFile = File(...),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        doc = await upload_document(
            db,
            owner=auth.user,
            file=file,
            title=title,
            ip=client_ip(request),
        )
    except HTTPException as exc:
        return RedirectResponse(
            url=f"/documents?error={quote(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/documents/{doc.id}?flash={quote('Document uploaded securely (private by default).')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/documents/{document_id}", response_class=HTMLResponse)
def document_detail_page(
    document_id: str,
    request: Request,
    flash: str | None = Query(default=None),
    error: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    doc = get_active_document_or_404(db, document_id)
    perm = require_can_view(db, auth.user, doc)
    owner_raw = db["users"].find_one({"_id": doc.owner_id})
    if owner_raw is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document owner not found")
    owner = User.from_doc(owner_raw)

    can_manage = perm in ("owner", "admin")
    can_download = perm in ("owner", "admin", "download")
    shares = get_document_shares(db, doc) if can_manage else []
    doc_audit = list_audit_logs_for_user(db, auth.user, document_id=doc.id, limit=50) if can_manage else []

    return templates.TemplateResponse(
        request,
        "document_detail.html",
        {
            "user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "doc": doc,
            "owner": owner,
            "permission": perm,
            "can_manage": can_manage,
            "can_download": can_download,
            "shares": shares,
            "doc_audit": doc_audit,
            "flash": flash,
            "error": error,
        },
    )


@router.get("/documents/{document_id}/view")
def document_view_content(
    document_id: str,
    request: Request,
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    return prepare_view_response(
        db,
        user=auth.user,
        document_id=document_id,
        ip=client_ip(request),
    )


@router.get("/documents/{document_id}/download")
def document_download_content(
    document_id: str,
    request: Request,
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    return prepare_download_response(
        db,
        user=auth.user,
        document_id=document_id,
        ip=client_ip(request),
    )


@router.post("/documents/{document_id}/share")
def document_share_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    target_email: str = Form(...),
    permission: str = Form(...),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        share_document(
            db,
            actor=auth.user,
            document_id=document_id,
            target_email=target_email,
            permission=permission,
            ip=client_ip(request),
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_403_FORBIDDEN:
            raise
        return RedirectResponse(
            url=f"/documents/{document_id}?error={quote(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/documents/{document_id}?flash={quote(f'Shared with {target_email} ({permission}).')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/documents/{document_id}/revoke")
def document_revoke_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    target_user_id: str = Form(...),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        revoke_share(
            db,
            actor=auth.user,
            document_id=document_id,
            target_user_id=target_user_id,
            ip=client_ip(request),
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_403_FORBIDDEN:
            raise
        return RedirectResponse(
            url=f"/documents/{document_id}?error={quote(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/documents/{document_id}?flash={quote('Access revoked immediately.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/documents/{document_id}/delete")
def document_delete_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    soft_delete_document(
        db,
        actor=auth.user,
        document_id=document_id,
        ip=client_ip(request),
    )
    return RedirectResponse(
        url=f"/documents?flash={quote('Document deleted. Audit history preserved.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/s/{share_token}")
def share_link_entry(
    share_token: str,
    request: Request,
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    doc, _ = resolve_share_token_for_user(db, share_token, auth.user, ip=client_ip(request))
    return RedirectResponse(url=f"/documents/{doc.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/s/{share_token}/download")
def share_link_download(
    share_token: str,
    request: Request,
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    doc, _ = resolve_share_token_for_user(db, share_token, auth.user, ip=client_ip(request))
    return prepare_download_response(
        db,
        user=auth.user,
        document_id=doc.id,
        ip=client_ip(request),
    )


@router.get("/audit", response_class=HTMLResponse)
def audit_log_page(
    request: Request,
    document_id: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    entries = list_audit_logs_for_user(db, auth.user, document_id=document_id, limit=300)
    chain_status = verify_audit_chain(db)

    owned_docs = [
        Document.from_doc(d)
        for d in db["documents"].find({"owner_id": auth.user.id}).sort("created_at", DESCENDING)
    ]

    return templates.TemplateResponse(
        request,
        "audit.html",
        {
            "user": auth.user,
            "csrf_token": auth.session.csrf_token,
            "entries": entries,
            "chain_status": chain_status,
            "selected_document_id": document_id or "",
            "owned_docs": owned_docs,
        },
    )
