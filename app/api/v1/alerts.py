import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, or_, select
from sqlalchemy.orm import Session

from app.api.deps import PageParams, paginate, require
from app.core.errors import NotFound
from app.db.session import get_db
from app.models import Alert, AlertHistory, Detection, InvestigationNote, SecurityEvent, User, detection_events
from app.schemas.common import Page
from app.schemas.events import EventSummary, Severity
from app.schemas.response import (
    AlertDetail,
    AlertOut,
    AlertStatus,
    AssignIn,
    DetectionOut,
    HistoryOut,
    NoteIn,
    NoteOut,
    StatusIn,
)
from app.services import alerts as service

router = APIRouter(prefix="/alerts", tags=["alerts"])
SEVERITY_RANK = {name: rank for rank, name in enumerate(service.SEVERITIES)}
read, manage = require("alerts:read"), require("alerts:manage")


def _get(db: Session, alert_id: uuid.UUID) -> Alert:
    alert = db.get(Alert, alert_id)
    if not alert:
        raise NotFound("Alert not found")
    return alert


@router.get("", response_model=Page[AlertOut])
def list_alerts(
    params: PageParams = Depends(), status: AlertStatus | None = None, severity: Severity | None = None,
    assignee_id: uuid.UUID | None = None, unassigned: bool = False, rule_id: uuid.UUID | None = None,
    technique: str | None = Query(None, pattern=r"^T\d{4}(\.\d{3})?$"),
    q: str | None = Query(None, max_length=100), start: datetime | None = None, end: datetime | None = None,
    _: User = Depends(read), db: Session = Depends(get_db),
):
    query = select(Alert)
    for column, value in ((Alert.status, status), (Alert.severity, severity),
                          (Alert.assignee_id, assignee_id), (Alert.rule_id, rule_id)):
        if value is not None:
            query = query.where(column == value)
    if unassigned:
        query = query.where(Alert.assignee_id.is_(None))
    if technique:
        query = query.where(Alert.id.in_(select(Detection.alert_id).where(
            Detection.mitre.contains([{"technique_id": technique}]))))
    if q:
        query = query.where(or_(Alert.title.icontains(q, autoescape=True),
                                Alert.description.icontains(q, autoescape=True)))
    if start:
        query = query.where(Alert.last_seen >= start)
    if end:
        query = query.where(Alert.first_seen <= end)
    return paginate(db, query, params, {"created_at": Alert.created_at, "last_seen": Alert.last_seen,
                                        "status": Alert.status,
                                        "severity": case(SEVERITY_RANK, value=Alert.severity)}, "-last_seen", Alert.id)


@router.get("/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: uuid.UUID, _: User = Depends(read), db: Session = Depends(get_db)):
    alert = _get(db, alert_id)
    notes = db.scalars(select(InvestigationNote).where(InvestigationNote.alert_id == alert_id)
                       .order_by(InvestigationNote.created_at)).all()
    history = db.scalars(select(AlertHistory).where(AlertHistory.alert_id == alert_id)
                         .order_by(AlertHistory.created_at)).all()
    return AlertDetail(
        **AlertOut.model_validate(alert).model_dump(),
        detections=[DetectionOut.model_validate(d) for d in alert.detections],
        notes=[NoteOut.model_validate(n) for n in notes],
        history=[HistoryOut.model_validate(h) for h in history],
        allowed_statuses=sorted(service.TRANSITIONS[alert.status]))


@router.get("/{alert_id}/events", response_model=Page[EventSummary])
def alert_events(alert_id: uuid.UUID, params: PageParams = Depends(), _: User = Depends(read),
                 db: Session = Depends(get_db)):
    _get(db, alert_id)
    query = select(SecurityEvent).where(SecurityEvent.id.in_(
        select(detection_events.c.event_id).join(Detection, Detection.id == detection_events.c.detection_id)
        .where(Detection.alert_id == alert_id)))
    return paginate(db, query, params, {"event_time": SecurityEvent.event_time}, "event_time", SecurityEvent.id)


@router.get("/{alert_id}/related", response_model=list[AlertOut])
def related(alert_id: uuid.UUID, _: User = Depends(read), db: Session = Depends(get_db)):
    """Other alerts that share a user, source address or host."""
    alert = _get(db, alert_id)
    overlaps = [Alert.entities.contains({field: [value]})
                for field, values in alert.entities.items() for value in values]
    if not overlaps:
        return []
    return db.scalars(select(Alert).where(Alert.id != alert.id, or_(*overlaps))
                      .order_by(Alert.last_seen.desc()).limit(50)).all()


@router.patch("/{alert_id}/status", response_model=AlertOut)
def set_status(alert_id: uuid.UUID, body: StatusIn, user: User = Depends(manage), db: Session = Depends(get_db)):
    alert = service.lock_alert(db, alert_id, body.version)
    service.change_status(db, alert, body.status, user, body.reason)
    db.commit()  # reopening while a newer open alert exists yields 409
    return alert


@router.patch("/{alert_id}/assignee", response_model=AlertOut)
def set_assignee(alert_id: uuid.UUID, body: AssignIn, user: User = Depends(manage), db: Session = Depends(get_db)):
    alert = service.lock_alert(db, alert_id, body.version)
    service.assign(db, alert, body.assignee_id, user)
    db.commit()
    return alert


@router.post("/{alert_id}/notes", response_model=NoteOut, status_code=201)
def add_note(alert_id: uuid.UUID, body: NoteIn, user: User = Depends(manage), db: Session = Depends(get_db)):
    note = service.add_note(db, _get(db, alert_id), body.body, user)
    db.commit()
    return note
