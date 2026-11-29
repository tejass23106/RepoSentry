import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, hash_token, password_hasher, verify_password
from app.core.config import settings
from app.core.errors import AppError
from app.core.rate_limit import enforce_ip_rate_limit, enforce_rate_limit
from app.db.session import get_db
from app.models import AuthSession, User
from app.schemas.auth import AuthOut, LoginIn, RegisterIn, user_out

router = APIRouter()
_DUMMY_PASSWORD_HASH = password_hasher.hash("not-a-real-password-used-for-timing")


def _limit_ip(request: Request, bucket: str, limit: int) -> None:
    enforce_ip_rate_limit(request, bucket, limit, 900)


def _issue_session(user: User, response: Response, db: Session) -> AuthOut:
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    lifetime = max(1, settings.auth_session_ttl_hours)
    db.add(AuthSession(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        csrf_token=csrf_token,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=lifetime),
    ))
    db.commit()
    response.set_cookie(
        key=settings.auth_cookie_name,
        value=raw_token,
        max_age=lifetime * 3600,
        httponly=True,
        secure=settings.auth_cookie_secure,
        samesite=settings.auth_cookie_samesite,
        path="/api/v1",
    )
    return AuthOut(user=user_out(user), csrf_token=csrf_token)


@router.post("/auth/register", response_model=AuthOut, status_code=201)
def register(body: RegisterIn, request: Request, response: Response, db: Session = Depends(get_db)):
    _limit_ip(request, "auth:register:ip", settings.register_rate_limit)
    enforce_rate_limit("auth:register:email", body.email, settings.register_rate_limit, 3600)
    if db.scalar(select(User.id).where(User.email == body.email)):
        raise AppError("ACCOUNT_EXISTS", "An account with that email already exists.", 409)

    user = User(email=body.email, password_hash=password_hasher.hash(body.password))
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppError("ACCOUNT_EXISTS", "An account with that email already exists.", 409) from exc
    return _issue_session(user, response, db)


@router.post("/auth/login", response_model=AuthOut)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    _limit_ip(request, "auth:login:ip", settings.login_rate_limit)
    enforce_rate_limit("auth:login:email", body.email, settings.login_rate_limit, 900)
    user = db.scalar(select(User).where(User.email == body.email))
    password_hash = user.password_hash if user else _DUMMY_PASSWORD_HASH
    valid = verify_password(password_hash, body.password)
    if not valid or user is None or not user.is_active:
        raise AppError("INVALID_CREDENTIALS", "Email or password is incorrect.", 401)
    return _issue_session(user, response, db)


@router.get("/auth/me", response_model=AuthOut)
def current_user(request: Request, user: User = Depends(get_current_user)):
    session: AuthSession = request.state.auth_session
    return AuthOut(user=user_out(user), csrf_token=session.csrf_token)


@router.post("/auth/logout", status_code=204)
def logout(request: Request, response: Response, db: Session = Depends(get_db),
           _: User = Depends(get_current_user)):
    db.delete(request.state.auth_session)
    db.commit()
    response.delete_cookie(
        key=settings.auth_cookie_name,
        httponly=True,
        secure=settings.auth_cookie_secure,
        samesite=settings.auth_cookie_samesite,
        path="/api/v1",
    )
    response.status_code = 204
    return response
