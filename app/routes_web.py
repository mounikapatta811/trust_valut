from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pymongo import DESCENDING
from pymongo.database import Database

from app.audit import anchor_current_head, verify_audit_chain
from app.authz import get_active_document_or_404, require_can_view
from app.config import settings
from app.database import get_db
from app.deps import AuthContext, get_optional_auth, require_web_auth
from app.models import DEFAULT_NOTIFICATION_PREFS, Document, User
from app.notifications import EVENT_LABELS
from app.security import SESSION_COOKIE_NAME, client_ip, verify_csrf_for_form
from app.services import (
    authenticate_user,
    begin_mfa_setup,
    change_user_password,
    complete_mfa_login,
    confirm_password_reset,
    deactivate_account,
    disable_mfa,
    enable_mfa,
    export_user_data,
    get_document_shares,
    get_security_dashboard,
    list_audit_logs_for_user,
    list_document_versions,
    list_trash_documents,
    logout_all_sessions,
    logout_session,
    permanently_delete_document,
    prepare_download_response,
    prepare_view_response,
    register_user,
    request_password_reset,
    resolve_share_token_for_user,
    restore_document,
    revoke_share,
    revoke_single_session,
    search_documents,
    share_document,
    soft_delete_document,
    update_document_metadata,
    update_notification_preferences,
    update_share,
    update_user_profile,
    upload_document,
    upload_document_version,
    verify_document_integrity,
)

templates = Jinja2Templates(directory="app/templates")
router = APIRouter(tags=["web"])
MFA_COOKIE_NAME = "tv_mfa_pending"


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
        res = authenticate_user(db, request, email=email, password=password)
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
        value=res["token"],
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
    flash: str | None = Query(default=None),
    auth: AuthContext | None = Depends(get_optional_auth),
):
    if auth is not None:
        return RedirectResponse(url=_safe_next_url(next), status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(
        request,
        "login.html",
        {"error": None, "flash": flash, "email": email or "", "next": next or ""},
    )


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    next: str | None = Form(default=None),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    try:
        res = authenticate_user(
            db,
            request,
            email=email,
            password=password,
            next_url=_safe_next_url(next),
        )
    except HTTPException as exc:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": exc.detail, "flash": None, "email": email, "next": next or ""},
            status_code=exc.status_code,
        )

    if res["mfa_required"]:
        resp = RedirectResponse(url="/login/mfa", status_code=status.HTTP_303_SEE_OTHER)
        resp.set_cookie(
            key=MFA_COOKIE_NAME,
            value=res["mfa_token"],
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=settings.mfa_challenge_ttl_minutes * 60,
            path="/login/mfa",
        )
        return resp

    resp = RedirectResponse(url=_safe_next_url(next), status_code=status.HTTP_303_SEE_OTHER)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=res["token"],
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return resp


@router.get("/login/mfa", response_class=HTMLResponse)
def login_mfa_page(request: Request):
    mfa_token = request.cookies.get(MFA_COOKIE_NAME, "")
    if not mfa_token:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request, "login_mfa.html", {"error": None})


@router.post("/login/mfa", response_class=HTMLResponse)
def login_mfa_submit(
    request: Request,
    code: str = Form(...),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    mfa_token = request.cookies.get(MFA_COOKIE_NAME, "")
    if not mfa_token:
        return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    try:
        _, raw_token, _, next_url = complete_mfa_login(db, request, mfa_token=mfa_token, code=code)
    except HTTPException as exc:
        return templates.TemplateResponse(
            request,
            "login_mfa.html",
            {"error": exc.detail},
            status_code=exc.status_code,
        )

    resp = RedirectResponse(url=_safe_next_url(next_url), status_code=status.HTTP_303_SEE_OTHER)
    resp.delete_cookie(MFA_COOKIE_NAME, path="/login/mfa")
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


@router.post("/logout-all")
def logout_all_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    logout_all_sessions(db, auth.user, request)
    resp = RedirectResponse(
        url=f"/login?flash={quote('Logged out from all active devices.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@router.get("/forgot-password", response_class=HTMLResponse)
def forgot_password_page(request: Request):
    return templates.TemplateResponse(
        request,
        "forgot_password.html",
        {"error": None, "flash": None, "smtp_configured": settings.smtp_configured},
    )


@router.post("/forgot-password", response_class=HTMLResponse)
def forgot_password_submit(
    request: Request,
    email: str = Form(...),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    try:
        request_password_reset(db, email=email, ip=client_ip(request))
    except HTTPException as exc:
        return templates.TemplateResponse(
            request,
            "forgot_password.html",
            {"error": exc.detail, "flash": None, "smtp_configured": settings.smtp_configured},
            status_code=exc.status_code,
        )
    return templates.TemplateResponse(
        request,
        "forgot_password.html",
        {
            "error": None,
            "flash": "If an account with that email exists, a reset link has been sent.",
            "smtp_configured": settings.smtp_configured,
        },
    )


@router.get("/reset-password", response_class=HTMLResponse)
def reset_password_page(request: Request, token: str = Query(default="")):
    return templates.TemplateResponse(request, "reset_password.html", {"token": token, "error": None})


@router.post("/reset-password", response_class=HTMLResponse)
def reset_password_submit(
    request: Request,
    token: str = Form(...),
    new_password: str = Form(...),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    try:
        confirm_password_reset(db, token=token, new_password=new_password, ip=client_ip(request))
    except HTTPException as exc:
        return templates.TemplateResponse(
            request,
            "reset_password.html",
            {"token": token, "error": exc.detail},
            status_code=exc.status_code,
        )
    return RedirectResponse(
        url=f"/login?flash={quote('Password updated. Please sign in.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


# --- Documents, Search, Organization, Trash ---

@router.get("/documents", response_class=HTMLResponse)
def my_documents_page(
    request: Request,
    tab: str = Query(default="all"),
    q: str = Query(default=""),
    category: str = Query(default=""),
    tag: str = Query(default=""),
    owner_email: str = Query(default=""),
    file_type: str = Query(default=""),
    permission: str = Query(default=""),
    date_from: str = Query(default=""),
    date_to: str = Query(default=""),
    sort: str = Query(default="newest"),
    page: int = Query(default=1, ge=1),
    flash: str | None = Query(default=None),
    error: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    owned_res = search_documents(
        db,
        auth.user,
        scope="owned",
        q=q,
        category=category,
        tag=tag,
        file_type=file_type,
        date_from=date_from,
        date_to=date_to,
        sort=sort,
        page=page if tab == "owned" else 1,
        page_size=12,
    )
    shared_res = search_documents(
        db,
        auth.user,
        scope="shared",
        q=q,
        category=category,
        tag=tag,
        owner_email=owner_email,
        file_type=file_type,
        permission=permission,
        date_from=date_from,
        date_to=date_to,
        sort=sort,
        page=page if tab == "shared" else 1,
        page_size=12,
    )
    return templates.TemplateResponse(
        request,
        "documents.html",
        {
            "user": auth.user,
            "active_nav": "documents",
            "csrf_token": auth.session.csrf_token,
            "owned_res": owned_res,
            "shared_res": shared_res,
            "owned": [item["document"] for item in owned_res["items"]],
            "shared": shared_res["items"],
            "tab": tab,
            "filters": {
                "q": q,
                "category": category,
                "tag": tag,
                "owner_email": owner_email,
                "file_type": file_type,
                "permission": permission,
                "date_from": date_from,
                "date_to": date_to,
                "sort": sort,
            },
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
    category: str = Form(default=""),
    tags: str = Form(default=""),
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
            category=category,
            tags=tags,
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
    version: int | None = Query(default=None),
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
    shares = get_document_shares(db, doc, include_expired=True) if can_manage else []
    versions = list_document_versions(db, user=auth.user, document_id=doc.id)
    doc_audit = list_audit_logs_for_user(db, auth.user, document_id=doc.id, limit=50) if can_manage else []

    preview_url = (
        f"/documents/{doc.id}/versions/{version}/view"
        if version is not None
        else f"/documents/{doc.id}/view"
    )

    return templates.TemplateResponse(
        request,
        "document_detail.html",
        {
            "user": auth.user,
            "active_nav": "documents",
            "csrf_token": auth.session.csrf_token,
            "doc": doc,
            "owner": owner,
            "permission": perm,
            "can_manage": can_manage,
            "can_download": can_download,
            "shares": shares,
            "versions": versions,
            "selected_version": version,
            "preview_url": preview_url,
            "doc_audit": doc_audit,
            "flash": flash,
            "error": error,
        },
    )


@router.post("/documents/{document_id}/metadata")
def document_metadata_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    title: str = Form(default=""),
    category: str = Form(default=""),
    tags: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    update_document_metadata(
        db,
        actor=auth.user,
        document_id=document_id,
        title=title or None,
        category=category,
        tags=tags,
        ip=client_ip(request),
    )
    return RedirectResponse(
        url=f"/documents/{document_id}?flash={quote('Document tags and category updated.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/documents/{document_id}/verify")
def document_verify_integrity_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    res = verify_document_integrity(db, user=auth.user, document_id=document_id, ip=client_ip(request))
    if res["valid"]:
        return RedirectResponse(
            url=f"/documents/{document_id}?flash={quote('SHA-256 integrity verified across all versions.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/documents/{document_id}?error={quote('Integrity check FAILED: checksum mismatch detected!')}",
        status_code=status.HTTP_303_SEE_OTHER,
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


@router.post("/documents/{document_id}/versions")
async def document_upload_version_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    comment: str = Form(default=""),
    file: UploadFile = File(...),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        ver = await upload_document_version(
            db,
            actor=auth.user,
            document_id=document_id,
            file=file,
            comment=comment,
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
        url=f"/documents/{document_id}?flash={quote(f'Uploaded version v{ver.version_number}.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/documents/{document_id}/versions/{version_number}/view")
def document_version_view_content(
    document_id: str,
    version_number: int,
    request: Request,
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    return prepare_view_response(
        db,
        user=auth.user,
        document_id=document_id,
        version_number=version_number,
        ip=client_ip(request),
    )


@router.get("/documents/{document_id}/versions/{version_number}/download")
def document_version_download_content(
    document_id: str,
    version_number: int,
    request: Request,
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    return prepare_download_response(
        db,
        user=auth.user,
        document_id=document_id,
        version_number=version_number,
        ip=client_ip(request),
    )


@router.post("/documents/{document_id}/share")
def document_share_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    target_email: str = Form(...),
    permission: str = Form(...),
    expires_in_hours: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    hours_val: float | None = None
    if expires_in_hours.strip():
        try:
            hours_val = float(expires_in_hours.strip())
        except ValueError:
            return RedirectResponse(
                url=f"/documents/{document_id}?error={quote('Invalid expiration duration')}",
                status_code=status.HTTP_303_SEE_OTHER,
            )

    try:
        share_document(
            db,
            actor=auth.user,
            document_id=document_id,
            target_email=target_email,
            permission=permission,
            expires_in_hours=hours_val,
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


@router.post("/documents/{document_id}/shares/{share_id}/update")
def document_share_update_submit(
    document_id: str,
    share_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    permission: str = Form(...),
    expiry_action: str = Form(default="keep"),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    clear_expiry = expiry_action == "never"
    hours_val: float | None = None
    if expiry_action not in ("keep", "never"):
        try:
            hours_val = float(expiry_action)
        except ValueError:
            hours_val = None

    try:
        update_share(
            db,
            actor=auth.user,
            document_id=document_id,
            share_id=share_id,
            permission=permission,
            expires_in_hours=hours_val,
            clear_expiry=clear_expiry,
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
        url=f"/documents/{document_id}?flash={quote('Share permissions updated.')}",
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
        url=f"/documents?flash={quote('Document moved to Trash. Shares revoked and audit history preserved.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/trash", response_class=HTMLResponse)
def trash_page(
    request: Request,
    flash: str | None = Query(default=None),
    error: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    trashed = list_trash_documents(db, auth.user)
    return templates.TemplateResponse(
        request,
        "trash.html",
        {
            "user": auth.user,
            "active_nav": "trash",
            "csrf_token": auth.session.csrf_token,
            "trashed": trashed,
            "flash": flash,
            "error": error,
        },
    )


@router.post("/documents/{document_id}/restore")
def document_restore_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    restore_document(db, actor=auth.user, document_id=document_id, ip=client_ip(request))
    return RedirectResponse(
        url=f"/documents/{document_id}?flash={quote('Document restored from Trash.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/documents/{document_id}/permanent-delete")
def document_permanent_delete_submit(
    document_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    permanently_delete_document(db, actor=auth.user, document_id=document_id, ip=client_ip(request))
    return RedirectResponse(
        url=f"/trash?flash={quote('Document permanently purged. Audit history preserved.')}",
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


# --- Security Dashboard, Audit, MFA, Notifications, Account Settings ---

@router.get("/security", response_class=HTMLResponse)
def security_dashboard_page(
    request: Request,
    flash: str | None = Query(default=None),
    error: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    dash = get_security_dashboard(db, auth.user, current_session_id=auth.session.id)
    return templates.TemplateResponse(
        request,
        "security.html",
        {
            "user": auth.user,
            "active_nav": "security",
            "csrf_token": auth.session.csrf_token,
            "dash": dash,
            "flash": flash,
            "error": error,
        },
    )


@router.post("/security/sessions/{session_id}/revoke")
def security_revoke_session_submit(
    session_id: str,
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    revoke_single_session(db, user=auth.user, session_id=session_id, ip=client_ip(request))
    return RedirectResponse(
        url=f"/security?flash={quote('Session revoked.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/settings/mfa", response_class=HTMLResponse)
def mfa_settings_page(
    request: Request,
    flash: str | None = Query(default=None),
    error: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
):
    return templates.TemplateResponse(
        request,
        "settings_mfa.html",
        {
            "user": auth.user,
            "active_nav": "mfa",
            "csrf_token": auth.session.csrf_token,
            "setup_data": None,
            "recovery_codes": None,
            "flash": flash,
            "error": error,
        },
    )


@router.post("/settings/mfa/setup", response_class=HTMLResponse)
def mfa_setup_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    setup_data = begin_mfa_setup(db, auth.user)
    return templates.TemplateResponse(
        request,
        "settings_mfa.html",
        {
            "user": auth.user,
            "active_nav": "mfa",
            "csrf_token": auth.session.csrf_token,
            "setup_data": setup_data,
            "recovery_codes": None,
            "flash": "Scan this QR code with your authenticator app and enter the 6-digit code below.",
            "error": None,
        },
    )


@router.post("/settings/mfa/enable", response_class=HTMLResponse)
def mfa_enable_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    code: str = Form(...),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        recovery_codes = enable_mfa(db, auth.user, code=code, ip=client_ip(request))
    except HTTPException as exc:
        return RedirectResponse(
            url=f"/settings/mfa?error={quote(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    refreshed = User.from_doc(db["users"].find_one({"_id": auth.user.id}))  # type: ignore[arg-type]
    return templates.TemplateResponse(
        request,
        "settings_mfa.html",
        {
            "user": refreshed,
            "active_nav": "mfa",
            "csrf_token": auth.session.csrf_token,
            "setup_data": None,
            "recovery_codes": recovery_codes,
            "flash": "MFA enabled! Save these single-use recovery codes in a safe place — they will not be shown again.",
            "error": None,
        },
    )


@router.post("/settings/mfa/disable")
def mfa_disable_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(...),
    code: str = Form(...),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        disable_mfa(db, auth.user, current_password=current_password, code=code, ip=client_ip(request))
    except HTTPException as exc:
        return RedirectResponse(
            url=f"/settings/mfa?error={quote(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/settings/mfa?flash={quote('MFA has been disabled.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/settings/notifications", response_class=HTMLResponse)
def notification_settings_page(
    request: Request,
    flash: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    logs = list(db["notification_logs"].find({"user_id": auth.user.id}).sort("created_at", DESCENDING).limit(25))
    return templates.TemplateResponse(
        request,
        "settings_notifications.html",
        {
            "user": auth.user,
            "active_nav": "notifications",
            "csrf_token": auth.session.csrf_token,
            "event_labels": EVENT_LABELS,
            "smtp_configured": settings.smtp_configured,
            "logs": logs,
            "flash": flash,
        },
    )


@router.post("/settings/notifications")
async def notification_settings_submit(
    request: Request,
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    form = await request.form()
    verify_csrf_for_form(request, auth.session, str(form.get("csrf_token", "")))
    prefs = {key: (key in form) for key in DEFAULT_NOTIFICATION_PREFS}
    update_notification_preferences(db, auth.user, prefs=prefs, ip=client_ip(request))
    return RedirectResponse(
        url=f"/settings/notifications?flash={quote('Notification preferences saved.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/settings/account", response_class=HTMLResponse)
def account_settings_page(
    request: Request,
    flash: str | None = Query(default=None),
    error: str | None = Query(default=None),
    auth: AuthContext = Depends(require_web_auth),
):
    return templates.TemplateResponse(
        request,
        "settings_account.html",
        {
            "user": auth.user,
            "active_nav": "account",
            "csrf_token": auth.session.csrf_token,
            "flash": flash,
            "error": error,
        },
    )


@router.post("/settings/account/profile")
def account_profile_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    full_name: str = Form(...),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        update_user_profile(db, auth.user, full_name=full_name, ip=client_ip(request))
    except HTTPException as exc:
        return RedirectResponse(
            url=f"/settings/account?error={quote(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/settings/account?flash={quote('Profile updated.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/settings/account/password")
def account_password_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(...),
    new_password: str = Form(...),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        change_user_password(
            db,
            auth.user,
            current_session_id=auth.session.id,
            current_password=current_password,
            new_password=new_password,
            ip=client_ip(request),
        )
    except HTTPException as exc:
        return RedirectResponse(
            url=f"/settings/account?error={quote(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    return RedirectResponse(
        url=f"/settings/account?flash={quote('Password changed and other sessions revoked.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/settings/account/export")
def account_export_download(
    request: Request,
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    data = export_user_data(db, auth.user, ip=client_ip(request))
    return Response(
        content=json.dumps(data, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="trustvault-export.json"'},
    )


@router.post("/settings/account/deactivate")
def account_deactivate_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    current_password: str = Form(...),
    mfa_code: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    try:
        deactivate_account(
            db,
            auth.user,
            current_password=current_password,
            mfa_code=mfa_code or None,
            ip=client_ip(request),
        )
    except HTTPException as exc:
        return RedirectResponse(
            url=f"/settings/account?error={quote(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    resp = RedirectResponse(
        url=f"/login?flash={quote('Your account has been deactivated and all active shares revoked.')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@router.get("/audit", response_class=HTMLResponse)
def audit_log_page(
    request: Request,
    document_id: str | None = Query(default=None),
    flash: str | None = Query(default=None),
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
            "active_nav": "audit",
            "csrf_token": auth.session.csrf_token,
            "entries": entries,
            "chain_status": chain_status,
            "selected_document_id": document_id or "",
            "owned_docs": owned_docs,
            "flash": flash,
        },
    )


@router.post("/audit/anchor")
def audit_anchor_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_web_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_csrf_for_form(request, auth.session, csrf_token)
    anchor = anchor_current_head(db)
    msg = f"Anchored chain head at seq #{anchor['seq']}." if anchor else "Audit log is empty."
    return RedirectResponse(url=f"/audit?flash={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)
