from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from pymongo.database import Database

from app.audit import anchor_current_head, verify_audit_chain
from app.authz import get_active_document_or_404, get_effective_permission
from app.config import settings
from app.database import get_db
from app.deps import AuthContext, require_api_auth
from app.security import SESSION_COOKIE_NAME, client_ip, verify_same_origin_for_api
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
    list_user_documents,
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

router = APIRouter(prefix="/api", tags=["api"])


class RegisterRequest(BaseModel):
    email: str
    full_name: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str
    mfa_code: str | None = None


class MfaVerifyRequest(BaseModel):
    mfa_token: str
    code: str


class MfaCodeRequest(BaseModel):
    code: str


class MfaDisableRequest(BaseModel):
    current_password: str
    code: str


class PasswordResetRequestBody(BaseModel):
    email: str


class PasswordResetConfirmBody(BaseModel):
    token: str
    new_password: str


class ProfileUpdateRequest(BaseModel):
    full_name: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


class NotificationPrefsRequest(BaseModel):
    prefs: dict[str, bool]


class DeactivateAccountRequest(BaseModel):
    current_password: str
    mfa_code: str | None = None


class DocumentMetadataUpdateRequest(BaseModel):
    title: str | None = None
    category: str | None = None
    tags: list[str] | str | None = None


class ShareRequest(BaseModel):
    target_email: str
    permission: str
    expires_at: str | None = None
    expires_in_hours: float | None = None


class ShareUpdateRequest(BaseModel):
    permission: str | None = None
    expires_at: str | None = None
    expires_in_hours: float | None = None
    clear_expiry: bool = False


class RevokeRequest(BaseModel):
    target_user_id: str


def _serialize_doc(doc, permission: str | None = None) -> dict:
    return {
        "id": doc.id,
        "owner_id": doc.owner_id,
        "title": doc.title,
        "original_filename": doc.original_filename,
        "content_type": doc.content_type,
        "size_bytes": doc.size_bytes,
        "sha256_digest": doc.sha256_digest,
        "current_version": doc.current_version,
        "category": doc.category,
        "tags": doc.tags,
        "created_at": doc.created_at.isoformat(),
        "deleted_at": doc.deleted_at.isoformat() if doc.deleted_at else None,
        "permission": permission,
    }


def _serialize_version(ver) -> dict:
    return {
        "id": ver.id,
        "document_id": ver.document_id,
        "version_number": ver.version_number,
        "original_filename": ver.original_filename,
        "content_type": ver.content_type,
        "size_bytes": ver.size_bytes,
        "sha256_digest": ver.sha256_digest,
        "uploaded_by_user_id": ver.uploaded_by_user_id,
        "uploaded_by_email": ver.uploaded_by_email,
        "comment": ver.comment,
        "created_at": ver.created_at.isoformat(),
    }


def _serialize_audit(entry) -> dict:
    return {
        "id": entry.id,
        "seq": entry.seq,
        "actor_id": entry.actor_id,
        "actor_email": entry.actor_email,
        "action": entry.action,
        "document_id": entry.document_id,
        "document_title": entry.document_title,
        "target_user_id": entry.target_user_id,
        "target_email": entry.target_email,
        "permission": entry.permission,
        "ip_address": entry.ip_address,
        "details": entry.details,
        "created_at": entry.created_at,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }


@router.get("/health")
def healthcheck(db: Database[dict[str, Any]] = Depends(get_db)):
    db.command("ping")
    return {"status": "ok", "app": settings.app_name, "database": "mongodb"}


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def api_register(
    payload: RegisterRequest,
    request: Request,
    db: Database[dict[str, Any]] = Depends(get_db),
):
    user = register_user(
        db,
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
        ip=client_ip(request),
    )
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
    }


@router.post("/auth/login")
def api_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Database[dict[str, Any]] = Depends(get_db),
):
    res = authenticate_user(
        db,
        request,
        email=payload.email,
        password=payload.password,
        mfa_code=payload.mfa_code,
    )
    if res["mfa_required"]:
        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={
                "mfa_required": True,
                "mfa_token": res["mfa_token"],
                "detail": "MFA verification required",
            },
        )

    user = res["user"]
    raw_token = res["token"]
    session_row = res["session"]
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return {
        "mfa_required": False,
        "access_token": raw_token,
        "token_type": "bearer",
        "csrf_token": session_row.csrf_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "mfa_enabled": user.mfa_enabled,
        },
    }


@router.post("/auth/mfa/verify")
def api_mfa_verify(
    payload: MfaVerifyRequest,
    request: Request,
    response: Response,
    db: Database[dict[str, Any]] = Depends(get_db),
):
    user, raw_token, session_row, _ = complete_mfa_login(
        db,
        request,
        mfa_token=payload.mfa_token,
        code=payload.code,
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    return {
        "access_token": raw_token,
        "token_type": "bearer",
        "csrf_token": session_row.csrf_token,
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "mfa_enabled": user.mfa_enabled,
        },
    }


@router.post("/auth/mfa/setup")
def api_mfa_setup(
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    return begin_mfa_setup(db, auth.user)


@router.post("/auth/mfa/enable")
def api_mfa_enable(
    payload: MfaCodeRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    recovery_codes = enable_mfa(db, auth.user, code=payload.code, ip=client_ip(request))
    return {"mfa_enabled": True, "recovery_codes": recovery_codes}


@router.post("/auth/mfa/disable")
def api_mfa_disable(
    payload: MfaDisableRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    disable_mfa(
        db,
        auth.user,
        current_password=payload.current_password,
        code=payload.code,
        ip=client_ip(request),
    )
    return {"mfa_enabled": False}


@router.post("/auth/logout")
def api_logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    logout_session(db, auth.session, auth.user, request)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@router.post("/auth/logout-all")
def api_logout_all(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    revoked_count = logout_all_sessions(db, auth.user, request)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out_all", "revoked_sessions": revoked_count}


@router.delete("/auth/sessions/{session_id}")
def api_revoke_session(
    session_id: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    revoke_single_session(db, user=auth.user, session_id=session_id, ip=client_ip(request))
    return {"status": "revoked", "session_id": session_id}


@router.post("/auth/password-reset/request")
def api_password_reset_request(
    payload: PasswordResetRequestBody,
    request: Request,
    db: Database[dict[str, Any]] = Depends(get_db),
):
    request_password_reset(db, email=payload.email, ip=client_ip(request))
    return {"status": "ok", "message": "If an account with that email exists, a reset link has been sent."}


@router.post("/auth/password-reset/confirm")
def api_password_reset_confirm(
    payload: PasswordResetConfirmBody,
    request: Request,
    db: Database[dict[str, Any]] = Depends(get_db),
):
    confirm_password_reset(db, token=payload.token, new_password=payload.new_password, ip=client_ip(request))
    return {"status": "password_reset"}


@router.get("/auth/me")
def api_me(auth: AuthContext = Depends(require_api_auth)):
    return {
        "id": auth.user.id,
        "email": auth.user.email,
        "full_name": auth.user.full_name,
        "role": auth.user.role,
        "mfa_enabled": auth.user.mfa_enabled,
        "notification_prefs": auth.user.notification_prefs,
    }


# --- Account Management & Data Export ---

@router.patch("/account/profile")
def api_update_profile(
    payload: ProfileUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    updated = update_user_profile(db, auth.user, full_name=payload.full_name, ip=client_ip(request))
    return {"id": updated.id, "email": updated.email, "full_name": updated.full_name}


@router.post("/account/password")
def api_change_password(
    payload: PasswordChangeRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    change_user_password(
        db,
        auth.user,
        current_session_id=auth.session.id,
        current_password=payload.current_password,
        new_password=payload.new_password,
        ip=client_ip(request),
    )
    return {"status": "password_changed"}


@router.get("/account/notifications")
def api_get_notifications(auth: AuthContext = Depends(require_api_auth)):
    return {"notification_prefs": auth.user.notification_prefs}


@router.put("/account/notifications")
def api_update_notifications(
    payload: NotificationPrefsRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    merged = update_notification_preferences(db, auth.user, prefs=payload.prefs, ip=client_ip(request))
    return {"notification_prefs": merged}


@router.get("/account/export")
def api_export_data(
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    data = export_user_data(db, auth.user, ip=client_ip(request))
    return Response(
        content=json.dumps(data, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="trustvault-export.json"'},
    )


@router.post("/account/deactivate")
def api_deactivate_account(
    payload: DeactivateAccountRequest,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    deactivate_account(
        db,
        auth.user,
        current_password=payload.current_password,
        mfa_code=payload.mfa_code,
        ip=client_ip(request),
    )
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "deactivated"}


# --- Documents, Search, Trash, Versions ---

@router.get("/documents")
def api_list_documents(
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    data = list_user_documents(db, auth.user)
    return {
        "owned": [_serialize_doc(d, "owner") for d in data["owned"]],
        "shared": [
            {
                **_serialize_doc(item["document"], item["permission"]),
                "owner_email": item["owner"].email,
                "share_token": item["share"].share_token,
                "expires_at": item["share"].expires_at.isoformat() if item["share"].expires_at else None,
            }
            for item in data["shared"]
        ],
    }


@router.get("/documents/search")
def api_search_documents(
    scope: str = Query(default="all"),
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
    page_size: int = Query(default=20, ge=1, le=100),
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    res = search_documents(
        db,
        auth.user,
        scope=scope,
        q=q,
        category=category,
        tag=tag,
        owner_email=owner_email,
        file_type=file_type,
        permission=permission,
        date_from=date_from,
        date_to=date_to,
        sort=sort,
        page=page,
        page_size=page_size,
    )
    return {
        "items": [
            {
                **_serialize_doc(item["document"], item["permission"]),
                "owner_email": item["owner_email"],
            }
            for item in res["items"]
        ],
        "total": res["total"],
        "page": res["page"],
        "page_size": res["page_size"],
        "total_pages": res["total_pages"],
    }


@router.post("/documents/upload", status_code=status.HTTP_201_CREATED)
async def api_upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: str | None = Form(default=None),
    category: str | None = Form(default=None),
    tags: str | None = Form(default=None),
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    doc = await upload_document(
        db,
        owner=auth.user,
        file=file,
        title=title,
        category=category,
        tags=tags,
        ip=client_ip(request),
    )
    return _serialize_doc(doc, "owner")


@router.get("/documents/{document_id}")
def api_get_document(
    document_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    doc = get_active_document_or_404(db, document_id)
    perm = get_effective_permission(db, auth.user, doc)
    if perm is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
    result = _serialize_doc(doc, perm)
    if perm in ("owner", "admin"):
        shares = get_document_shares(db, doc)
        result["shares"] = [
            {
                "id": s.id,
                "shared_with_user_id": s.shared_with_user_id,
                "shared_with_email": s.shared_with_user.email if s.shared_with_user else "unknown",
                "permission": s.permission,
                "share_token": s.share_token,
                "created_at": s.created_at.isoformat(),
                "expires_at": s.expires_at.isoformat() if s.expires_at else None,
            }
            for s in shares
        ]
    return result


@router.patch("/documents/{document_id}")
def api_update_document_metadata(
    document_id: str,
    payload: DocumentMetadataUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    doc = update_document_metadata(
        db,
        actor=auth.user,
        document_id=document_id,
        title=payload.title,
        category=payload.category,
        tags=payload.tags,
        ip=client_ip(request),
    )
    return _serialize_doc(doc, "owner")


@router.get("/documents/{document_id}/view")
def api_view_document(
    document_id: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    return prepare_view_response(
        db,
        user=auth.user,
        document_id=document_id,
        ip=client_ip(request),
    )


@router.get("/documents/{document_id}/download")
def api_download_document(
    document_id: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    return prepare_download_response(
        db,
        user=auth.user,
        document_id=document_id,
        ip=client_ip(request),
    )


@router.post("/documents/{document_id}/verify-integrity")
def api_verify_document_integrity(
    document_id: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    return verify_document_integrity(db, user=auth.user, document_id=document_id, ip=client_ip(request))


@router.get("/documents/{document_id}/versions")
def api_list_versions(
    document_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    versions = list_document_versions(db, user=auth.user, document_id=document_id)
    return {"versions": [_serialize_version(v) for v in versions]}


@router.post("/documents/{document_id}/versions", status_code=status.HTTP_201_CREATED)
async def api_upload_version(
    document_id: str,
    request: Request,
    file: UploadFile = File(...),
    comment: str | None = Form(default=None),
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    ver = await upload_document_version(
        db,
        actor=auth.user,
        document_id=document_id,
        file=file,
        comment=comment,
        ip=client_ip(request),
    )
    return _serialize_version(ver)


@router.get("/documents/{document_id}/versions/{version_number}/view")
def api_view_document_version(
    document_id: str,
    version_number: int,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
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
def api_download_document_version(
    document_id: str,
    version_number: int,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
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
def api_share_document(
    document_id: str,
    payload: ShareRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    share = share_document(
        db,
        actor=auth.user,
        document_id=document_id,
        target_email=payload.target_email,
        permission=payload.permission,
        expires_at=payload.expires_at,
        expires_in_hours=payload.expires_in_hours,
        ip=client_ip(request),
    )
    return {
        "share_id": share.id,
        "document_id": share.document_id,
        "shared_with_user_id": share.shared_with_user_id,
        "permission": share.permission,
        "share_token": share.share_token,
        "share_url": f"/s/{share.share_token}",
        "expires_at": share.expires_at.isoformat() if share.expires_at else None,
    }


@router.patch("/documents/{document_id}/shares/{share_id}")
def api_update_share(
    document_id: str,
    share_id: str,
    payload: ShareUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    share = update_share(
        db,
        actor=auth.user,
        document_id=document_id,
        share_id=share_id,
        permission=payload.permission,
        expires_at=payload.expires_at,
        expires_in_hours=payload.expires_in_hours,
        clear_expiry=payload.clear_expiry,
        ip=client_ip(request),
    )
    return {
        "share_id": share.id,
        "document_id": share.document_id,
        "shared_with_user_id": share.shared_with_user_id,
        "permission": share.permission,
        "share_token": share.share_token,
        "expires_at": share.expires_at.isoformat() if share.expires_at else None,
    }


@router.post("/documents/{document_id}/revoke")
def api_revoke_share(
    document_id: str,
    payload: RevokeRequest,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    count = revoke_share(
        db,
        actor=auth.user,
        document_id=document_id,
        target_user_id=payload.target_user_id,
        ip=client_ip(request),
    )
    return {"status": "revoked", "revoked_count": count}


@router.delete("/documents/{document_id}")
def api_delete_document(
    document_id: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    doc = soft_delete_document(
        db,
        actor=auth.user,
        document_id=document_id,
        ip=client_ip(request),
    )
    return {"status": "deleted", "document_id": doc.id}


@router.get("/trash")
def api_list_trash(
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    docs = list_trash_documents(db, auth.user)
    return {"items": [_serialize_doc(d, "owner") for d in docs]}


@router.post("/documents/{document_id}/restore")
def api_restore_document(
    document_id: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    doc = restore_document(db, actor=auth.user, document_id=document_id, ip=client_ip(request))
    return _serialize_doc(doc, "owner")


@router.delete("/documents/{document_id}/permanent")
def api_permanent_delete_document(
    document_id: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    doc = permanently_delete_document(db, actor=auth.user, document_id=document_id, ip=client_ip(request))
    return {"status": "permanently_deleted", "document_id": doc.id}


@router.get("/s/{share_token}")
def api_access_via_share_token(
    share_token: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    doc, _ = resolve_share_token_for_user(db, share_token, auth.user, ip=client_ip(request))
    return prepare_view_response(
        db,
        user=auth.user,
        document_id=doc.id,
        ip=client_ip(request),
    )


@router.get("/s/{share_token}/download")
def api_download_via_share_token(
    share_token: str,
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    doc, _ = resolve_share_token_for_user(db, share_token, auth.user, ip=client_ip(request))
    return prepare_download_response(
        db,
        user=auth.user,
        document_id=doc.id,
        ip=client_ip(request),
    )


@router.get("/security/dashboard")
def api_security_dashboard(
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    data = get_security_dashboard(db, auth.user, current_session_id=auth.session.id)
    return {
        "mfa_enabled": data["mfa_enabled"],
        "failed_login_count": data["failed_login_count"],
        "audit_status": data["audit_status"],
        "active_sessions": [
            {
                **s,
                "created_at": s["created_at"].isoformat(),
                "last_seen_at": s["last_seen_at"].isoformat() if s["last_seen_at"] else None,
                "expires_at": s["expires_at"].isoformat(),
            }
            for s in data["active_sessions"]
        ],
        "active_shares": [
            {
                **sh,
                "created_at": sh["created_at"].isoformat(),
                "expires_at": sh["expires_at"].isoformat() if sh["expires_at"] else None,
            }
            for sh in data["active_shares"]
        ],
        "expiring_shares": [
            {
                **sh,
                "created_at": sh["created_at"].isoformat(),
                "expires_at": sh["expires_at"].isoformat() if sh["expires_at"] else None,
            }
            for sh in data["expiring_shares"]
        ],
        "account_activity": [_serialize_audit(e) for e in data["account_activity"]],
        "doc_access_events": [_serialize_audit(e) for e in data["doc_access_events"]],
        "unauthorized_attempts": [_serialize_audit(e) for e in data["unauthorized_attempts"]],
        "admin_summary": data["admin_summary"],
    }


@router.get("/audit")
def api_list_audit(
    document_id: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    entries = list_audit_logs_for_user(db, auth.user, document_id=document_id, limit=limit)
    return {"entries": [_serialize_audit(e) for e in entries]}


@router.get("/audit/verify")
def api_verify_audit_chain(
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    return verify_audit_chain(db)


@router.post("/audit/anchor")
def api_anchor_audit_chain(
    request: Request,
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    anchor = anchor_current_head(db)
    return {"status": "anchored" if anchor else "empty", "anchor": anchor}


@router.api_route("/audit/{path:path}", methods=["POST", "PUT", "PATCH", "DELETE"])
def api_audit_immutable_block(path: str, auth: AuthContext = Depends(require_api_auth)):
    raise HTTPException(
        status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
        detail="Audit trail is strictly append-only and cannot be modified or deleted",
    )
