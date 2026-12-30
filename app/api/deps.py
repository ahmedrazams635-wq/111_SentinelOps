"""Authentication, authorization, rate limiting and pagination dependencies."""
import uuid
from datetime import UTC, datetime

import jwt
from fastapi import Depends, Query, Request
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import ratelimit, security
from app.core.config import get_settings
from app.core.errors import Forbidden, Invalid, Unauthorized
from app.db.session import get_db
from app.models import EventSource, User, UserSession

_READ = {"events:read", "sources:read", "rules:read", "detections:read", "alerts:read",
         "incidents:read", "analytics:read"}
_ANALYST = _READ | {"events:raw", "alerts:manage", "incidents:write"}
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "read_only": _READ,
    "soc_analyst": _ANALYST,
    "incident_responder": _ANALYST | {"incidents:close"},
    "security_admin": _ANALYST | {"incidents:close", "events:manage", "sources:manage",
                                  "rules:manage", "users:manage", "audit:read"},
}

bearer = HTTPBearer(auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False, description="Event source key")


def client_ip(request: Request) -> str:
    # Proxy headers are deliberately ignored: they are spoofable unless a trusted
    # proxy is configured (uvicorn --forwarded-allow-ips).
    return (request.client.host if request.client else "unknown")[:45]


def current_session(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer), db: Session = Depends(get_db),
) -> UserSession:
    if creds is None:
        raise Unauthorized("Authentication required")
    try:
        claims = security.decode_token(creds.credentials, "access")
        session = db.get(UserSession, uuid.UUID(claims["sid"]))
    except (jwt.PyJWTError, ValueError):
        raise Unauthorized("Invalid or expired token") from None
    # Looked up on every request so logout, disabling and role changes apply at once.
    if (session is None or session.revoked_at or str(session.user_id) != claims["sub"]
            or session.expires_at <= datetime.now(UTC) or not session.user.is_active):
        raise Unauthorized("Session is no longer valid")
    return session


def current_user(request: Request, session: UserSession = Depends(current_session)) -> User:
    ratelimit.check("api", str(session.user_id), get_settings().rate_limit_api_per_minute)
    request.state.user_id = str(session.user_id)
    return session.user


def can(user: User, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(user.role, set())


def require(permission: str):
    def dependency(user: User = Depends(current_user)) -> User:
        if not can(user, permission):
            raise Forbidden("Your role does not permit this action")
        return user
    return dependency


def current_source(
    request: Request, key: str | None = Depends(api_key_header), db: Session = Depends(get_db),
) -> EventSource:
    parts = security.split_api_key(key or "")
    source = db.scalar(select(EventSource).where(EventSource.key_id == parts[0])) if parts else None
    if source is None or not source.is_active or not security.hashes_equal(source.key_hash, security.sha256(parts[1])):
        ratelimit.check("badkey", client_ip(request), 30)
        raise Unauthorized("Invalid or inactive source API key")
    request.state.source_id = str(source.id)
    return source


class PageParams:
    def __init__(self, page: int = Query(1, ge=1, le=10_000), page_size: int = Query(25, ge=1, le=200),
                 sort: str | None = Query(None, description="Field name; prefix with - for descending")):
        self.page, self.page_size, self.sort = page, page_size, sort


def paginate(db: Session, query, params: PageParams, sortable: dict, default: str, tiebreak) -> dict:
    sort = params.sort or default
    column = sortable.get(sort.lstrip("-"))
    if column is None:
        raise Invalid(f"Cannot sort by that field. Allowed: {', '.join(sorted(sortable))}")
    total = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    order = column.desc() if sort.startswith("-") else column.asc()
    rows = db.scalars(query.order_by(order, tiebreak).offset((params.page - 1) * params.page_size)
                      .limit(params.page_size)).all()
    return {"items": rows, "total": total, "page": params.page, "page_size": params.page_size}
