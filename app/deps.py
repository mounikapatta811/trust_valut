from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import Depends, HTTPException, Request, status
from pymongo.database import Database

from app.database import get_db
from app.models import User, UserSession
from app.security import resolve_session_from_request


@dataclass
class AuthContext:
    user: User
    session: UserSession


class WebAuthRedirect(Exception):
    def __init__(self, next_url: str) -> None:
        self.next_url = next_url


def get_optional_auth(
    request: Request,
    db: Database[dict[str, Any]] = Depends(get_db),
) -> AuthContext | None:
    session_row = resolve_session_from_request(request, db)
    if session_row is None:
        return None
    user_raw = db["users"].find_one({"_id": session_row.user_id})
    if user_raw is None:
        return None
    user = User.from_doc(user_raw)
    if not user.is_active:
        return None
    return AuthContext(user=user, session=session_row)


def require_api_auth(
    auth: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return auth


def require_web_auth(
    request: Request,
    auth: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    if auth is None:
        next_url = request.url.path
        if request.url.query:
            next_url = f"{next_url}?{request.url.query}"
        raise WebAuthRedirect(next_url=next_url)
    return auth
