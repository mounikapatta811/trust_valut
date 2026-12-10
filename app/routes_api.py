from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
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
    confirm_password_reset,
    get_document_shares,
    list_audit_logs_for_user,
    list_document_versions,
    list_user_documents,
    logout_all_sessions,
    logout_session,
    prepare_download_response,
    prepare_view_response,
    register_user,
    request_password_reset,
    resolve_share_token_for_user,
    revoke_share,
    share_document,
    soft_delete_document,
    update_share,
    upload_document,
    upload_document_version,
)

router = APIRouter(prefix="/api", tags=["api"])


class RegisterRequest(BaseModel):
    email: str
    full_name: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


class PasswordResetRequestBody(BaseModel):
    email: str


class PasswordResetConfirmBody(BaseModel):
    token: str
    new_password: str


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
        "created_at": doc.created_at.isoformat(),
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
    user, raw_token, session_row = authenticate_user(
        db,
        request,
        email=payload.email,
        password=payload.password,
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
        },
    }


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
    }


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


@router.post("/documents/upload", status_code=status.HTTP_201_CREATED)
async def api_upload_document(
    request: Request,
    file: UploadFile = File(...),
    title: str | None = Form(default=None),
    auth: AuthContext = Depends(require_api_auth),
    db: Database[dict[str, Any]] = Depends(get_db),
):
    verify_same_origin_for_api(request)
    doc = await upload_document(
        db,
        owner=auth.user,
        file=file,
        title=title,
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
