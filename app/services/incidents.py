"""Incident lifecycle. Every change is written to the incident's activity log."""
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import Conflict, Invalid, NotFound
from app.models import (
    Alert,
    Detection,
    Incident,
    IncidentActivity,
    InvestigationNote,
    SecurityEvent,
    User,
    detection_events,
    incident_alerts,
    utcnow,
)
from app.services.alerts import SEVERITIES, change_status, check_assignee

TRANSITIONS = {
    "open": {"investigating", "closed"},
    "investigating": {"contained", "resolved", "closed"},
    "contained": {"investigating", "resolved"},
    "resolved": {"investigating", "closed"},
    "closed": {"investigating"},
}


def activity(db: Session, incident: Incident, action: str, actor: User, **details) -> None:
    db.add(IncidentActivity(incident_id=incident.id, action=action, actor_id=actor.id, details=details))


def lock_incident(db: Session, incident_id: uuid.UUID, expected_version: int | None = None) -> Incident:
    incident = db.get(Incident, incident_id, with_for_update=True, populate_existing=True)
    if incident is None:
        raise NotFound("Incident not found")
    if expected_version is not None and incident.version != expected_version:
        raise Conflict("Incident was changed by someone else; reload and retry")
    return incident


def add_alerts(db: Session, incident: Incident, alert_ids: list[uuid.UUID], actor: User) -> None:
    alerts = db.scalars(select(Alert).where(Alert.id.in_(alert_ids)).order_by(Alert.id).with_for_update()).all()
    if len(alerts) != len(set(alert_ids)):
        raise NotFound("One or more alerts do not exist")
    linked = {a.id for a in incident.alerts}
    for alert in alerts:
        if alert.id in linked:
            continue
        if alert.status == "false_positive":
            raise Invalid("A false-positive alert cannot be added to an incident")
        incident.alerts.append(alert)
        activity(db, incident, "alert_added", actor, alert_id=str(alert.id), title=alert.title)
        if alert.status in ("new", "acknowledged"):
            change_status(db, alert, "investigating", actor, f"Linked to incident {incident.id}")


def create(db: Session, actor: User, title: str, description: str, severity: str | None,
           alert_ids: list[uuid.UUID]) -> Incident:
    alerts = db.scalars(select(Alert).where(Alert.id.in_(alert_ids))).all()
    if not alerts:
        raise NotFound("No matching alerts")
    severity = severity or max((a.severity for a in alerts), key=SEVERITIES.index)
    incident = Incident(title=title, description=description, severity=severity, created_by=actor.id)
    db.add(incident)
    db.flush()
    activity(db, incident, "created", actor, severity=severity)
    add_alerts(db, incident, alert_ids, actor)
    return incident


def update(db: Session, incident: Incident, actor: User, *, status=None, severity=None,
           classification=None, reason=None, assignee_id=None, set_assignee=False) -> None:
    reason = (reason or "").strip()
    if classification and classification != incident.classification:
        if not reason:
            raise Invalid("A reason is required to change the classification")
        activity(db, incident, "classification_changed", actor, previous=incident.classification,
                 classification=classification, reason=reason)
        incident.classification = classification
    if status and status != incident.status:
        if status not in TRANSITIONS[incident.status]:
            raise Conflict(f"Cannot change status from {incident.status} to {status}")
        if status in ("resolved", "closed") and not reason:
            raise Invalid("A reason is required to resolve or close an incident")
        activity(db, incident, "status_changed", actor, previous=incident.status, status=status, reason=reason)
        incident.status = status
        incident.closed_at = utcnow() if status == "closed" else None
    if severity and severity != incident.severity:
        activity(db, incident, "severity_changed", actor, previous=incident.severity, severity=severity)
        incident.severity = severity
    if set_assignee and assignee_id != incident.assignee_id:
        if assignee_id:
            check_assignee(db, assignee_id)
        activity(db, incident, "assigned", actor, assignee_id=str(assignee_id) if assignee_id else None)
        incident.assignee_id = assignee_id
    incident.version += 1


def related_events(incident_id: uuid.UUID):
    """Query for every event supporting any alert in the incident."""
    return (select(SecurityEvent).where(SecurityEvent.id.in_(
        select(detection_events.c.event_id)
        .join(Detection, Detection.id == detection_events.c.detection_id)
        .join(incident_alerts, incident_alerts.c.alert_id == Detection.alert_id)
        .where(incident_alerts.c.incident_id == incident_id))))


def timeline(db: Session, incident: Incident, event_limit: int = 500) -> list[dict]:
    items = [{"time": a.created_at, "kind": "activity", "id": a.id, "summary": a.action,
              "actor_id": a.actor_id, "details": a.details}
             for a in db.scalars(select(IncidentActivity).where(IncidentActivity.incident_id == incident.id))]
    items += [{"time": n.created_at, "kind": "note", "id": n.id, "summary": n.body,
               "actor_id": n.author_id, "details": {}}
              for n in db.scalars(select(InvestigationNote).where(InvestigationNote.incident_id == incident.id))]
    items += [{"time": a.first_seen, "kind": "alert", "id": a.id, "summary": a.title,
               "actor_id": None, "details": {"severity": a.severity}} for a in incident.alerts]
    events = db.scalars(related_events(incident.id).order_by(SecurityEvent.event_time).limit(event_limit))
    items += [{"time": e.event_time, "kind": "event", "id": e.id, "summary": e.description,
               "actor_id": None, "details": {"category": e.category, "action": e.action}} for e in events]
    return sorted(items, key=lambda i: (i["time"], i["kind"]))
