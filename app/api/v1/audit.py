import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import PageParams, paginate, require
from app.db.session import get_db
from app.models import AuditLog, User
from app.schemas.admin import AuditOut
from app.schemas.common import Page

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=Page[AuditOut])
def list_audit(params: PageParams = Depends(), action: str | None = Query(None, max_length=64),
               actor_id: uuid.UUID | None = None, start: datetime | None = None, end: datetime | None = None,
               _: User = Depends(require("audit:read")), db: Session = Depends(get_db)):
    query = select(AuditLog)
    if action:
        query = query.where(AuditLog.action == action)
    if actor_id:
        query = query.where(AuditLog.actor_id == actor_id)
    if start:
        query = query.where(AuditLog.created_at >= start)
    if end:
        query = query.where(AuditLog.created_at <= end)
    return paginate(db, query, params, {"created_at": AuditLog.created_at}, "-created_at", AuditLog.id)
