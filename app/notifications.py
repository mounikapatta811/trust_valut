from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Any, Callable

from pymongo.database import Database

from app.config import settings
from app.models import DEFAULT_NOTIFICATION_PREFS, User, new_uuid, utcnow

EVENT_LABELS: dict[str, str] = {
    "share_granted": "Document shared with you",
    "permission_changed": "Document permission updated",
    "access_revoked": "Document access revoked",
    "share_expiring": "Document share expiring soon",
    "version_uploaded": "New document version uploaded",
    "suspicious_login": "Suspicious login activity detected",
}

_test_mail_hook: Callable[[str, str, str], None] | None = None


def set_notification_hook(hook: Callable[[str, str, str], None] | None) -> None:
    """Allow automated tests to intercept outgoing notifications safely without SMTP."""
    global _test_mail_hook
    _test_mail_hook = hook


def _deliver_smtp(recipient_email: str, subject: str, body: str) -> None:
    if _test_mail_hook is not None:
        _test_mail_hook(recipient_email, subject, body)
        return

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_from or settings.smtp_user
    msg["To"] = recipient_email
    msg.set_content(body)

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
        if settings.smtp_use_tls:
            smtp.starttls()
        if settings.smtp_user and settings.smtp_password:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(msg)


def send_event_notification(
    db: Database[dict[str, Any]],
    *,
    recipient: User,
    event_type: str,
    subject: str,
    body: str,
    document_id: str | None = None,
) -> str:
    """
    Send a secure email notification respecting user preferences.
    Never logs SMTP credentials, document contents, or share tokens.
    """
    prefs = dict(DEFAULT_NOTIFICATION_PREFS)
    prefs.update(recipient.notification_prefs)

    if not prefs.get(event_type, True):
        status = "skipped_preference"
    elif _test_mail_hook is None and not settings.smtp_configured:
        status = "skipped_unconfigured"
    else:
        try:
            _deliver_smtp(recipient.email, subject, body)
            status = "sent"
        except Exception:
            status = "failed"

    db["notification_logs"].insert_one(
        {
            "_id": new_uuid(),
            "user_id": recipient.id,
            "recipient_email": recipient.email,
            "event_type": event_type,
            "subject": subject[:160],
            "document_id": document_id,
            "status": status,
            "created_at": utcnow(),
        }
    )
    return status


def notify_share_granted(
    db: Database[dict[str, Any]],
    *,
    recipient: User,
    owner_email: str,
    doc_id: str,
    doc_title: str,
    permission: str,
    expires_at_iso: str | None = None,
) -> str:
    base = settings.app_base_url.rstrip("/")
    expiry_line = f"Expires at: {expires_at_iso}\n" if expires_at_iso else "Expiration: Never\n"
    body = (
        f"Hello {recipient.full_name},\n\n"
        f"{owner_email} shared the document '{doc_title}' with you ({permission} access).\n"
        f"{expiry_line}\n"
        f"Open securely in {settings.app_name}: {base}/documents/{doc_id}\n"
    )
    return send_event_notification(
        db,
        recipient=recipient,
        event_type="share_granted",
        subject=f"[{settings.app_name}] Document shared: {doc_title}",
        body=body,
        document_id=doc_id,
    )


def notify_permission_changed(
    db: Database[dict[str, Any]],
    *,
    recipient: User,
    owner_email: str,
    doc_id: str,
    doc_title: str,
    permission: str,
) -> str:
    base = settings.app_base_url.rstrip("/")
    body = (
        f"Hello {recipient.full_name},\n\n"
        f"{owner_email} updated your access on '{doc_title}' to '{permission}'.\n\n"
        f"View details: {base}/documents/{doc_id}\n"
    )
    return send_event_notification(
        db,
        recipient=recipient,
        event_type="permission_changed",
        subject=f"[{settings.app_name}] Access updated: {doc_title}",
        body=body,
        document_id=doc_id,
    )


def notify_access_revoked(
    db: Database[dict[str, Any]],
    *,
    recipient: User,
    owner_email: str,
    doc_id: str,
    doc_title: str,
) -> str:
    base = settings.app_base_url.rstrip("/")
    body = (
        f"Hello {recipient.full_name},\n\n"
        f"Your access to '{doc_title}' has been revoked by {owner_email}.\n"
        f"Manage your documents: {base}/documents\n"
    )
    return send_event_notification(
        db,
        recipient=recipient,
        event_type="access_revoked",
        subject=f"[{settings.app_name}] Access revoked: {doc_title}",
        body=body,
        document_id=doc_id,
    )


def notify_share_expiring(
    db: Database[dict[str, Any]],
    *,
    recipient: User,
    doc_id: str,
    doc_title: str,
    expires_at_iso: str,
) -> str:
    base = settings.app_base_url.rstrip("/")
    body = (
        f"Hello {recipient.full_name},\n\n"
        f"Your access to '{doc_title}' is scheduled to expire at {expires_at_iso}.\n"
        f"Open document: {base}/documents/{doc_id}\n"
    )
    return send_event_notification(
        db,
        recipient=recipient,
        event_type="share_expiring",
        subject=f"[{settings.app_name}] Access expiring soon: {doc_title}",
        body=body,
        document_id=doc_id,
    )


def notify_version_uploaded(
    db: Database[dict[str, Any]],
    *,
    recipient: User,
    uploader_email: str,
    doc_id: str,
    doc_title: str,
    version_number: int,
) -> str:
    base = settings.app_base_url.rstrip("/")
    body = (
        f"Hello {recipient.full_name},\n\n"
        f"{uploader_email} uploaded version v{version_number} of '{doc_title}'.\n"
        f"Open document: {base}/documents/{doc_id}\n"
    )
    return send_event_notification(
        db,
        recipient=recipient,
        event_type="version_uploaded",
        subject=f"[{settings.app_name}] New version v{version_number}: {doc_title}",
        body=body,
        document_id=doc_id,
    )


def notify_suspicious_login(
    db: Database[dict[str, Any]],
    *,
    user: User,
    reason: str,
    ip_address: str | None,
) -> str:
    base = settings.app_base_url.rstrip("/")
    body = (
        f"Hello {user.full_name},\n\n"
        f"Security alert on your {settings.app_name} account: {reason}.\n"
        f"Source IP: {ip_address or 'unknown'}\n\n"
        f"Review active sessions and security activity immediately: {base}/security\n"
    )
    return send_event_notification(
        db,
        recipient=user,
        event_type="suspicious_login",
        subject=f"[{settings.app_name}] Security alert: suspicious login activity",
        body=body,
    )
