import hashlib
import hmac
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import AppError
from app.db.session import get_db
from app.models import AuthSession, User

password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    raw_token = request.cookies.get(settings.auth_cookie_name)
    if not raw_token:
        raise AppError("UNAUTHORIZED", "Sign in to continue.", 401)
    session = db.scalar(
        select(AuthSession)
        .join(User)
        .where(
            AuthSession.token_hash == hash_token(raw_token),
            AuthSession.expires_at > datetime.now(timezone.utc),
            User.is_active.is_(True),
        )
    )
    if session is None:
        raise AppError("UNAUTHORIZED", "Your session has expired. Sign in again.", 401)

    if request.method not in ("GET", "HEAD", "OPTIONS"):
        csrf = request.headers.get("X-CSRF-Token", "")
        if not csrf or not hmac.compare_digest(csrf, session.csrf_token):
            raise AppError("CSRF_INVALID", "A valid CSRF token is required.", 403)

    request.state.auth_session = session
    return session.user


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False
