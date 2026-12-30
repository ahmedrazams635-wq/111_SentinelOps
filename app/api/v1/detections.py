import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import PageParams, paginate, require
from app.core.errors import NotFound
from app.db.session import get_db
from app.models import Detection, SecurityEvent, User, detection_events
from app.schemas.common import Page
from app.schemas.events import EventSummary, Severity
from app.schemas.response import DetectionDetail, DetectionOut

router = APIRouter(prefix="/detections", tags=["detections"])
read = require("detections:read")
EVENT_CAP = 500


@router.get("", response_model=Page[DetectionOut])
def list_detections(
    params: PageParams = Depends(), rule_id: uuid.UUID | None = None, severity: Severity | None = None,
    event_id: uuid.UUID | None = Query(None, description="Only detections supported by this event"),
    technique: str | None = Query(None, pattern=r"^T\d{4}(\.\d{3})?$"),
    tactic: str | None = Query(None, pattern=r"^TA\d{4}$"),
    start: datetime | None = None, end: datetime | None = None,
    _: User = Depends(read), db: Session = Depends(get_db),
):
    query = select(Detection)
    if event_id:
        query = query.where(Detection.id.in_(select(detection_events.c.detection_id)
                                             .where(detection_events.c.event_id == event_id)))
    if rule_id:
        query = query.where(Detection.rule_id == rule_id)
    if severity:
        query = query.where(Detection.severity == severity)
    if technique:
        query = query.where(Detection.mitre.contains([{"technique_id": technique}]))
    if tactic:
        query = query.where(Detection.mitre.contains([{"tactics": [{"id": tactic}]}]))
    if start:
        query = query.where(Detection.last_event_at >= start)
    if end:
        query = query.where(Detection.first_event_at <= end)
    return paginate(db, query, params, {"created_at": Detection.created_at, "last_event_at": Detection.last_event_at},
                    "-last_event_at", Detection.id)


@router.get("/{detection_id}", response_model=DetectionDetail)
def get_detection(detection_id: uuid.UUID, _: User = Depends(read), db: Session = Depends(get_db)):
    detection = db.get(Detection, detection_id)
    if not detection:
        raise NotFound("Detection not found")
    events = db.scalars(select(SecurityEvent).join(
        detection_events, detection_events.c.event_id == SecurityEvent.id)
        .where(detection_events.c.detection_id == detection_id)
        .order_by(SecurityEvent.event_time).limit(EVENT_CAP)).all()
    return DetectionDetail(
        **DetectionOut.model_validate(detection).model_dump(),
        events=[EventSummary.model_validate(e) for e in events],
        events_truncated=detection.event_count > len(events))
