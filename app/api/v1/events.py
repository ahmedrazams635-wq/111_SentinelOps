import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.deps import PageParams, can, current_source, paginate, require
from app.core import ratelimit
from app.core.config import get_settings
from app.core.errors import NotFound
from app.db.session import get_db
from app.ingestion.syslog import SyslogError, parse
from app.models import EventSource, IngestionFailure, SecurityEvent, User
from app.schemas.admin import FailureOut
from app.schemas.common import Page
from app.schemas.events import (
    BatchIn,
    Category,
    EventDetail,
    EventIn,
    EventSummary,
    IngestResult,
    Severity,
    SyslogIn,
)
from app.services import audit, ingestion, search

router = APIRouter(prefix="/events", tags=["events"])
read = require("events:read")


def _ingest(db: Session, source: EventSource, items: list[dict]) -> IngestResult:
    ratelimit.check("ingest", str(source.id), get_settings().rate_limit_ingest_per_minute, cost=len(items))
    return ingestion.ingest(db, source, items)


@router.post("", response_model=IngestResult, status_code=202, openapi_extra={
    "requestBody": {"required": True, "content": {"application/json": {"schema": EventIn.model_json_schema()}}}})
def ingest_one(event: dict, response: Response, source: EventSource = Depends(current_source),
               db: Session = Depends(get_db)):
    """One structured event (see the EventIn schema). 202 accepted, 200 duplicate, 422 rejected."""
    result = _ingest(db, source, [event])
    response.status_code = 422 if result.rejected else 200 if result.duplicates else 202
    return result


@router.post("/batch", response_model=IngestResult, status_code=202)
def ingest_batch(body: BatchIn, source: EventSource = Depends(current_source), db: Session = Depends(get_db)):
    """Partial success: inspect `results` for per-item status."""
    return _ingest(db, source, body.events)


@router.post("/syslog", response_model=IngestResult, status_code=202)
def ingest_syslog(body: SyslogIn, source: EventSource = Depends(current_source), db: Session = Depends(get_db)):
    """RFC 3164 / 5424 lines over authenticated HTTP."""
    items = []
    for line in body.lines[: get_settings().max_batch_size + 1]:
        try:
            items.append(parse(line))
        except SyslogError:
            items.append({"metadata": {"raw_line": line[:4096]}})
    return _ingest(db, source, items)


@router.get("/search", response_model=Page[dict])
def search_events(q: str = Query(min_length=1, max_length=200), page: int = Query(1, ge=1, le=400),
                  page_size: int = Query(25, ge=1, le=25), category: Category | None = None,
                  severity: Severity | None = None, _: User = Depends(read)):
    items, total = search.search(q, page, page_size, category, severity)
    return {"items": items, "total": total, "page": page, "page_size": page_size}


@router.get("/failures", response_model=Page[FailureOut])
def failures(params: PageParams = Depends(), source_id: uuid.UUID | None = None,
             _: User = Depends(require("events:manage")), db: Session = Depends(get_db)):
    query = select(IngestionFailure)
    if source_id:
        query = query.where(IngestionFailure.source_id == source_id)
    return paginate(db, query, params, {"created_at": IngestionFailure.created_at}, "-created_at",
                    IngestionFailure.id)


@router.post("/reprocess")
def reprocess(actor: User = Depends(require("events:manage")), db: Session = Depends(get_db)):
    """Retry failed events, including those that exhausted automatic retries."""
    events = db.scalars(select(SecurityEvent).where(SecurityEvent.processing_status == "failed")
                        .limit(500)).all()
    for event in events:
        event.processing_status, event.attempts = "pending", 0
    audit.record(db, "events.reprocess", "event", actor=actor, count=len(events))
    db.commit()
    queued = ingestion.dispatch(db, [e.id for e in events])
    return {"requeued": len(events), "queued": queued}


@router.get("", response_model=Page[EventSummary])
def list_events(
    params: PageParams = Depends(), category: Category | None = None, severity: Severity | None = None,
    action: str | None = Query(None, max_length=64), outcome: str | None = Query(None, max_length=16),
    username: str | None = Query(None, max_length=255), host: str | None = Query(None, max_length=255),
    ip: str | None = Query(None, max_length=45, description="Matches source or destination"),
    source_id: uuid.UUID | None = None, start: datetime | None = None, end: datetime | None = None,
    q: str | None = Query(None, max_length=100, description="Substring of the description"),
    _: User = Depends(read), db: Session = Depends(get_db),
):
    E = SecurityEvent
    query = select(E)
    for column, value in ((E.category, category), (E.severity, severity), (E.action, action),
                          (E.outcome, outcome), (E.username, username and username.lower()),
                          (E.host, host and host.lower()), (E.source_id, source_id)):
        if value is not None:
            query = query.where(column == value)
    if ip:
        query = query.where(or_(E.src_ip == ip, E.dst_ip == ip))
    if start:
        query = query.where(E.event_time >= start)
    if end:
        query = query.where(E.event_time <= end)
    if q:
        query = query.where(E.description.icontains(q, autoescape=True))
    return paginate(db, query, params, {"event_time": E.event_time, "received_at": E.received_at}, "-event_time", E.id)


@router.get("/{event_id}", response_model=EventDetail)
def get_event(event_id: uuid.UUID, user: User = Depends(read), db: Session = Depends(get_db)):
    event = db.get(SecurityEvent, event_id)
    if not event:
        raise NotFound("Event not found")
    detail = EventDetail.model_validate(event, from_attributes=True)
    if not can(user, "events:raw"):
        detail.raw = None
    return detail
