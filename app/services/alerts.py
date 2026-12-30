"""Alert creation/correlation and the analyst lifecycle."""
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import Conflict, Invalid, NotFound
from app.models import (
    OPEN_ALERT_STATUSES,
    Alert,
    AlertHistory,
    Detection,
    DetectionRule,
    InvestigationNote,
    SecurityEvent,
    User,
    utcnow,
)

SEVERITIES = ["informational", "low", "medium", "high", "critical"]
TRANSITIONS = {
    "new": {"acknowledged", "investigating", "resolved", "false_positive"},
    "acknowledged": {"investigating", "resolved", "false_positive"},
    "investigating": {"resolved", "false_positive"},
    "resolved": {"investigating"},
    "false_positive": {"investigating"},
}
ENTITY_FIELDS = ("username", "src_ip", "host")
MAX_ENTITY_VALUES = 50


def history(db: Session, alert: Alert, action: str, actor: User | None = None, **details) -> None:
    db.add(AlertHistory(alert_id=alert.id, action=action, actor_id=actor.id if actor else None, details=details))


def merge_entities(current: dict, events: list[SecurityEvent]) -> dict:
    out = {}
    for f in ENTITY_FIELDS:
        values = set(current.get(f, [])) | {getattr(e, f) for e in events if getattr(e, f)}
        out[f] = sorted(values)[:MAX_ENTITY_VALUES]
    return out


def raise_alert(db: Session, rule: DetectionRule, detection: Detection,
                events: list[SecurityEvent], is_new: bool) -> Alert:
    """One open alert per rule and group; further detections correlate into it."""
    dedup_key = f"{rule.key}:{detection.group_key}"
    if detection.alert_id:
        alert = db.get(Alert, detection.alert_id, with_for_update=True)
    else:
        alert = db.scalar(select(Alert).where(Alert.dedup_key == dedup_key,
                                              Alert.status.in_(OPEN_ALERT_STATUSES)).with_for_update())
    if alert is None:
        who = ", ".join(str(v) for k, v in detection.group_values.items() if k != "event" and v is not None)
        alert = Alert(
            rule_id=rule.id, dedup_key=dedup_key, title=(f"{rule.name}: {who}" if who else rule.name)[:255],
            description=detection.explanation, severity=detection.severity,
            entities=merge_entities({}, events), first_seen=detection.first_event_at,
            last_seen=detection.last_event_at, is_synthetic=any(e.is_synthetic for e in events))
        db.add(alert)
        db.flush()
        history(db, alert, "created", detection_id=str(detection.id), severity=alert.severity)
    else:
        if is_new:
            alert.occurrence_count += 1
            history(db, alert, "detection_correlated", detection_id=str(detection.id))
        alert.entities = merge_entities(alert.entities, events)
        alert.first_seen = min(alert.first_seen, detection.first_event_at)
        alert.last_seen = max(alert.last_seen, detection.last_event_at)
        alert.description = detection.explanation
        if SEVERITIES.index(detection.severity) > SEVERITIES.index(alert.severity):
            history(db, alert, "severity_raised", previous=alert.severity, severity=detection.severity)
            alert.severity = detection.severity
    detection.alert_id = alert.id
    db.flush()
    return alert


def lock_alert(db: Session, alert_id: uuid.UUID, expected_version: int | None) -> Alert:
    alert = db.get(Alert, alert_id, with_for_update=True, populate_existing=True)
    if alert is None:
        raise NotFound("Alert not found")
    if expected_version is not None and alert.version != expected_version:
        raise Conflict("Alert was changed by someone else; reload and retry")
    return alert


def change_status(db: Session, alert: Alert, status: str, actor: User, reason: str | None) -> None:
    if status not in TRANSITIONS[alert.status]:
        raise Conflict(f"Cannot change status from {alert.status} to {status}")
    if status in ("resolved", "false_positive") and not (reason or "").strip():
        raise Invalid("A reason is required to close an alert")
    history(db, alert, "status_changed", actor, previous=alert.status, status=status, reason=reason)
    alert.status = status
    alert.version += 1


def assign(db: Session, alert: Alert, assignee_id: uuid.UUID | None, actor: User) -> None:
    if assignee_id:
        check_assignee(db, assignee_id)
    history(db, alert, "assigned", actor, assignee_id=str(assignee_id) if assignee_id else None)
    alert.assignee_id = assignee_id
    alert.version += 1


def check_assignee(db: Session, user_id: uuid.UUID) -> None:
    user = db.get(User, user_id)
    if not user or not user.is_active or user.role == "read_only":
        raise Invalid("Assignee must be an active user who can work on alerts")


def add_note(db: Session, alert: Alert, body: str, actor: User) -> InvestigationNote:
    note = InvestigationNote(alert_id=alert.id, body=body, author_id=actor.id, created_at=utcnow())
    db.add(note)
    history(db, alert, "note_added", actor)
    return note
