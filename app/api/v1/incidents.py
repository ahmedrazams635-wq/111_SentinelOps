import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import PageParams, can, paginate, require
from app.core.errors import Forbidden, NotFound
from app.db.session import get_db
from app.models import Alert, Incident, IncidentActivity, InvestigationNote, User, utcnow
from app.schemas.common import Page
from app.schemas.events import EventSummary, Severity
from app.schemas.response import (
    AlertIdsIn,
    AlertOut,
    HistoryOut,
    IncidentCreate,
    IncidentDetail,
    IncidentOut,
    IncidentStatus,
    IncidentUpdate,
    NoteIn,
    NoteOut,
    TimelineItem,
)
from app.services import audit
from app.services import incidents as service

router = APIRouter(prefix="/incidents", tags=["incidents"])
read, write = require("incidents:read"), require("incidents:write")


def _get(db: Session, incident_id: uuid.UUID) -> Incident:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise NotFound("Incident not found")
    return incident


def _detail(db: Session, incident: Incident) -> IncidentDetail:
    notes = db.scalars(select(InvestigationNote).where(InvestigationNote.incident_id == incident.id)
                       .order_by(InvestigationNote.created_at)).all()
    return IncidentDetail(
        **IncidentOut.model_validate(incident).model_dump(),
        alerts=[AlertOut.model_validate(a) for a in incident.alerts],
        notes=[NoteOut.model_validate(n) for n in notes],
        allowed_statuses=sorted(service.TRANSITIONS[incident.status]))


@router.get("", response_model=Page[IncidentOut])
def list_incidents(params: PageParams = Depends(), status: IncidentStatus | None = None,
                   severity: Severity | None = None, assignee_id: uuid.UUID | None = None,
                   q: str | None = Query(None, max_length=100),
                   alert_id: uuid.UUID | None = Query(None, description="Only incidents containing this alert"),
                   _: User = Depends(read), db: Session = Depends(get_db)):
    query = select(Incident)
    for column, value in ((Incident.status, status), (Incident.severity, severity),
                          (Incident.assignee_id, assignee_id)):
        if value is not None:
            query = query.where(column == value)
    if alert_id:
        query = query.where(Incident.alerts.any(Alert.id == alert_id))
    if q:
        query = query.where(Incident.title.icontains(q, autoescape=True))
    return paginate(db, query, params, {"created_at": Incident.created_at, "updated_at": Incident.updated_at},
                    "-created_at", Incident.id)


@router.post("", response_model=IncidentDetail, status_code=201)
def create_incident(body: IncidentCreate, user: User = Depends(write), db: Session = Depends(get_db)):
    incident = service.create(db, user, body.title, body.description, body.severity, body.alert_ids)
    audit.record(db, "incident.created", "incident", incident.id, user)
    db.commit()
    return _detail(db, incident)


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: uuid.UUID, _: User = Depends(read), db: Session = Depends(get_db)):
    return _detail(db, _get(db, incident_id))


@router.patch("/{incident_id}", response_model=IncidentDetail)
def update_incident(incident_id: uuid.UUID, body: IncidentUpdate, user: User = Depends(write),
                    db: Session = Depends(get_db)):
    incident = service.lock_incident(db, incident_id, body.version)
    needs_close = (body.classification not in (None, incident.classification)
                   or body.status in ("resolved", "closed")
                   or (incident.status == "closed" and body.status is not None))
    if needs_close and not can(user, "incidents:close"):
        raise Forbidden("Confirming, resolving, closing or reopening needs an Incident Responder")
    service.update(db, incident, user, status=body.status, severity=body.severity,
                   classification=body.classification, reason=body.reason, assignee_id=body.assignee_id,
                   set_assignee="assignee_id" in body.model_fields_set)
    audit.record(db, "incident.updated", "incident", incident.id, user,
                 changes=body.model_dump(mode="json", exclude_unset=True, exclude={"reason"}))
    db.commit()
    return _detail(db, incident)


@router.post("/{incident_id}/alerts", response_model=IncidentDetail)
def link_alerts(incident_id: uuid.UUID, body: AlertIdsIn, user: User = Depends(write),
                db: Session = Depends(get_db)):
    incident = service.lock_incident(db, incident_id)
    service.add_alerts(db, incident, body.alert_ids, user)
    incident.version += 1
    db.commit()
    return _detail(db, incident)


@router.post("/{incident_id}/notes", response_model=NoteOut, status_code=201)
def add_note(incident_id: uuid.UUID, body: NoteIn, user: User = Depends(write), db: Session = Depends(get_db)):
    incident = service.lock_incident(db, incident_id)
    note = InvestigationNote(incident_id=incident.id, author_id=user.id, body=body.body, created_at=utcnow())
    db.add(note)
    service.activity(db, incident, "note_added", user)
    db.commit()
    return note


@router.get("/{incident_id}/events", response_model=Page[EventSummary])
def incident_events(incident_id: uuid.UUID, params: PageParams = Depends(), _: User = Depends(read),
                    db: Session = Depends(get_db)):
    _get(db, incident_id)
    query = service.related_events(incident_id)
    model = query.column_descriptions[0]["entity"]
    return paginate(db, query, params, {"event_time": model.event_time}, "event_time", model.id)


@router.get("/{incident_id}/timeline", response_model=list[TimelineItem])
def incident_timeline(incident_id: uuid.UUID, _: User = Depends(read), db: Session = Depends(get_db)):
    """Activities, notes, alerts and up to 500 supporting events in time order."""
    return service.timeline(db, _get(db, incident_id))


@router.get("/{incident_id}/history", response_model=list[HistoryOut])
def incident_history(incident_id: uuid.UUID, _: User = Depends(read), db: Session = Depends(get_db)):
    _get(db, incident_id)
    return db.scalars(select(IncidentActivity).where(IncidentActivity.incident_id == incident_id)
                      .order_by(IncidentActivity.created_at)).all()
