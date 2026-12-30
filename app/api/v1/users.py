import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.api.deps import PageParams, client_ip, paginate, require
from app.core import security
from app.core.errors import Conflict, NotFound
from app.db.session import get_db
from app.models import User, UserSession
from app.schemas.auth import SessionOut, UserCreate, UserOut, UserRef, UserUpdate
from app.schemas.common import Page
from app.services import audit

router = APIRouter(prefix="/users", tags=["users"])
admin = require("users:manage")


def _get(db: Session, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    if not user:
        raise NotFound("User not found")
    return user


def _revoke(db: Session, user_id: uuid.UUID) -> None:
    db.execute(update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
               .values(revoked_at=datetime.now(UTC)))


@router.get("/assignees", response_model=list[UserRef])
def assignees(_: User = Depends(require("alerts:read")), db: Session = Depends(get_db)):
    return db.scalars(select(User).where(User.is_active, User.role != "read_only").order_by(User.full_name)).all()


@router.get("", response_model=Page[UserOut])
def list_users(params: PageParams = Depends(), _: User = Depends(admin), db: Session = Depends(get_db)):
    return paginate(db, select(User), params, {"email": User.email, "created_at": User.created_at}, "email", User.id)


@router.post("", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, request: Request, actor: User = Depends(admin), db: Session = Depends(get_db)):
    email = body.email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise Conflict("A user with that email already exists")
    user = User(email=email, full_name=body.full_name, role=body.role,
                password_hash=security.hash_password(body.password.get_secret_value()))
    db.add(user)
    db.flush()
    audit.record(db, "user.created", "user", user.id, actor, ip=client_ip(request), role=user.role)
    db.commit()
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdate, request: Request, actor: User = Depends(admin),
                db: Session = Depends(get_db)):
    # Lock all admins so two concurrent demotions cannot remove the last one.
    admins = set(db.scalars(select(User.id).where(User.role == "security_admin", User.is_active)
                            .order_by(User.id).with_for_update()))
    user = _get(db, user_id)
    changes = body.model_dump(exclude_unset=True, exclude_none=True)
    removes_admin = user.id in admins and (changes.get("is_active") is False
                                           or changes.get("role", user.role) != "security_admin")
    if removes_admin and len(admins) == 1:
        raise Conflict("The last active Security Admin cannot be disabled or demoted")
    before = {k: getattr(user, k) for k in changes}
    for key, value in changes.items():
        setattr(user, key, value)
    if changes.get("is_active") is False or "role" in changes:
        _revoke(db, user.id)
    audit.record(db, "user.updated", "user", user.id, actor, ip=client_ip(request), before=before, after=changes)
    db.commit()
    return user


@router.post("/{user_id}/unlock", response_model=UserOut)
def unlock(user_id: uuid.UUID, actor: User = Depends(admin), db: Session = Depends(get_db)):
    user = _get(db, user_id)
    user.locked_until, user.failed_logins = None, 0
    audit.record(db, "user.unlocked", "user", user.id, actor)
    db.commit()
    return user


@router.get("/{user_id}/sessions", response_model=list[SessionOut])
def sessions(user_id: uuid.UUID, _: User = Depends(admin), db: Session = Depends(get_db)):
    _get(db, user_id)
    return db.scalars(select(UserSession).where(UserSession.user_id == user_id)
                      .order_by(UserSession.created_at.desc()).limit(100)).all()


@router.post("/{user_id}/sessions/revoke", status_code=204)
def revoke_sessions(user_id: uuid.UUID, actor: User = Depends(admin), db: Session = Depends(get_db)):
    _get(db, user_id)
    _revoke(db, user_id)
    audit.record(db, "user.sessions_revoked", "user", user_id, actor)
    db.commit()
