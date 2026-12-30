import uuid
from datetime import UTC, datetime, timedelta

import jwt
from fastapi import APIRouter, Depends, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.deps import ROLE_PERMISSIONS, client_ip, current_session, current_user
from app.core import ratelimit, security
from app.core.config import get_settings
from app.core.errors import Invalid, Unauthorized
from app.db.session import get_db
from app.models import User, UserSession
from app.schemas.auth import LoginIn, MeOut, PasswordChangeIn, RefreshIn, TokenOut, UserOut
from app.services import audit

router = APIRouter(prefix="/auth", tags=["auth"])


def _tokens(session: UserSession) -> TokenOut:
    refresh = security.create_token("refresh", session.user_id, session.id)
    session.refresh_hash = security.sha256(refresh)
    return TokenOut(access_token=security.create_token("access", session.user_id, session.id),
                    refresh_token=refresh, expires_in=get_settings().access_token_minutes * 60)


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    s, ip, email = get_settings(), client_ip(request), body.email.strip().lower()
    ratelimit.check("login-ip", ip, s.rate_limit_login_per_minute)
    ratelimit.check("login-user", security.sha256(email), s.rate_limit_login_per_minute)
    user = db.scalar(select(User).where(User.email == email).with_for_update())
    valid = security.verify_password(user.password_hash if user else security.DUMMY_HASH,
                                     body.password.get_secret_value())
    now = datetime.now(UTC)
    locked = bool(user and user.locked_until and user.locked_until > now)
    if not user or not valid or not user.is_active or locked:
        if user and not locked and not valid:
            user.failed_logins += 1
            if user.failed_logins >= s.max_failed_logins:
                user.locked_until, user.failed_logins = now + timedelta(minutes=s.lockout_minutes), 0
                audit.record(db, "auth.account_locked", "user", user.id, actor_label=email, ip=ip)
        audit.record(db, "auth.login_failed", "user", user.id if user else None, actor_label=email, ip=ip)
        db.commit()
        raise Unauthorized("Invalid email or password")  # same answer for every cause
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now
    session = UserSession(id=uuid.uuid4(), user_id=user.id, ip=ip, refresh_hash="",
                          user_agent=request.headers.get("user-agent", "")[:200],
                          expires_at=now + timedelta(days=s.refresh_token_days))
    tokens = _tokens(session)
    db.add(session)
    audit.record(db, "auth.login", "session", session.id, actor=user, ip=ip)
    db.commit()
    return tokens


@router.post("/refresh", response_model=TokenOut)
def refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)):
    ratelimit.check("refresh", client_ip(request), get_settings().rate_limit_login_per_minute * 3)
    try:
        claims = security.decode_token(body.refresh_token, "refresh")
        session = db.get(UserSession, uuid.UUID(claims["sid"]), with_for_update=True)
    except (jwt.PyJWTError, ValueError):
        raise Unauthorized("Invalid or expired token") from None
    if session is None or session.revoked_at or session.expires_at <= datetime.now(UTC) \
            or not session.user.is_active:
        raise Unauthorized("Session is no longer valid")
    if not security.hashes_equal(session.refresh_hash, security.sha256(body.refresh_token)):
        # A rotated token was replayed: assume theft and end the session.
        session.revoked_at = datetime.now(UTC)
        audit.record(db, "auth.refresh_reuse", "session", session.id, actor=session.user, ip=client_ip(request))
        db.commit()
        raise Unauthorized("Session is no longer valid")
    tokens = _tokens(session)
    db.commit()
    return tokens


@router.post("/logout", status_code=204)
def logout(session: UserSession = Depends(current_session), db: Session = Depends(get_db)):
    session.revoked_at = datetime.now(UTC)
    audit.record(db, "auth.logout", "session", session.id, actor=session.user)
    db.commit()


@router.get("/me", response_model=MeOut)
def me(user: User = Depends(current_user)):
    return MeOut(**UserOut.model_validate(user).model_dump(), permissions=sorted(ROLE_PERMISSIONS[user.role]))


@router.post("/password", status_code=204)
def change_password(body: PasswordChangeIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ratelimit.check("password", str(user.id), 5)
    if not security.verify_password(user.password_hash, body.current_password.get_secret_value()):
        raise Invalid("Current password is incorrect")
    user.password_hash = security.hash_password(body.new_password.get_secret_value())
    db.execute(update(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
               .values(revoked_at=datetime.now(UTC)))
    audit.record(db, "auth.password_changed", "user", user.id, actor=user)
    db.commit()
