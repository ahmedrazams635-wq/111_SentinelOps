import uuid

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import PageParams, paginate, require
from app.core import security
from app.core.errors import Conflict, NotFound
from app.db.session import get_db
from app.models import ContextEntry, EventSource, User
from app.schemas.admin import ContextIn, ContextOut, SourceCreate, SourceOut, SourceUpdate, SourceWithKey
from app.schemas.common import Page
from app.services import audit

router = APIRouter(prefix="/sources", tags=["sources"])
read, manage = require("sources:read"), require("sources:manage")


def _get(db: Session, source_id: uuid.UUID) -> EventSource:
    source = db.get(EventSource, source_id)
    if not source:
        raise NotFound("Source not found")
    return source


@router.get("/context", response_model=list[ContextOut])
def list_context(_: User = Depends(read), db: Session = Depends(get_db)):
    return db.scalars(select(ContextEntry).order_by(ContextEntry.kind, ContextEntry.key).limit(1000)).all()


@router.put("/context", response_model=ContextOut)
def upsert_context(body: ContextIn, actor: User = Depends(manage), db: Session = Depends(get_db)):
    entry = db.scalar(select(ContextEntry).where(ContextEntry.kind == body.kind, ContextEntry.key == body.key))
    if entry:
        entry.attributes = body.attributes
    else:
        entry = ContextEntry(**body.model_dump())
        db.add(entry)
    db.flush()
    audit.record(db, "context.saved", "context", entry.id, actor, kind=body.kind)
    db.commit()
    return entry


@router.delete("/context/{entry_id}", status_code=204)
def delete_context(entry_id: uuid.UUID, actor: User = Depends(manage), db: Session = Depends(get_db)):
    entry = db.get(ContextEntry, entry_id)
    if not entry:
        raise NotFound("Context entry not found")
    db.delete(entry)
    audit.record(db, "context.deleted", "context", entry_id, actor)
    db.commit()


@router.get("", response_model=Page[SourceOut])
def list_sources(params: PageParams = Depends(), active: bool | None = None,
                 _: User = Depends(read), db: Session = Depends(get_db)):
    query = select(EventSource)
    if active is not None:
        query = query.where(EventSource.is_active == active)
    return paginate(db, query, params, {"name": EventSource.name, "last_seen_at": EventSource.last_seen_at},
                    "name", EventSource.id)


@router.post("", response_model=SourceWithKey, status_code=201)
def create_source(body: SourceCreate, actor: User = Depends(manage), db: Session = Depends(get_db)):
    if db.scalar(select(EventSource.id).where(EventSource.name == body.name)):
        raise Conflict("A source with that name already exists")
    key, key_id, key_hash = security.new_api_key()
    data = body.model_dump(mode="json")
    source = EventSource(**data, key_id=key_id, key_hash=key_hash)
    db.add(source)
    db.flush()
    audit.record(db, "source.created", "source", source.id, actor, name=source.name)
    db.commit()
    return SourceWithKey(**SourceOut.model_validate(source).model_dump(), api_key=key)


@router.patch("/{source_id}", response_model=SourceOut)
def update_source(source_id: uuid.UUID, body: SourceUpdate, actor: User = Depends(manage),
                  db: Session = Depends(get_db)):
    source = _get(db, source_id)
    changes = body.model_dump(mode="json", exclude_unset=True, exclude_none=True)
    for key, value in changes.items():
        setattr(source, key, value)
    audit.record(db, "source.updated", "source", source.id, actor, changes=changes)
    db.commit()
    return source


@router.post("/{source_id}/rotate-key", response_model=SourceWithKey)
def rotate_key(source_id: uuid.UUID, actor: User = Depends(manage), db: Session = Depends(get_db)):
    source = _get(db, source_id)
    key, source.key_id, source.key_hash = security.new_api_key()
    audit.record(db, "source.key_rotated", "source", source.id, actor)
    db.commit()
    return SourceWithKey(**SourceOut.model_validate(source).model_dump(), api_key=key)
