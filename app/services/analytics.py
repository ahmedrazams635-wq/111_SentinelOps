"""Aggregations over stored data. All times are UTC."""
from datetime import datetime

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.models import Alert, Detection, DetectionRule, EventSource, Incident, SecurityEvent


def _counts(db: Session, column, *where) -> list[dict]:
    rows = db.execute(select(column, func.count()).where(*where).group_by(column)
                      .order_by(func.count().desc(), column))
    return [{"key": k, "count": n} for k, n in rows]


def events_by_category(db, start, end):
    return _counts(db, SecurityEvent.category, SecurityEvent.event_time.between(start, end))


def alerts_by_severity(db, start, end):
    return _counts(db, Alert.severity, Alert.first_seen.between(start, end))


def incident_status(db, start, end):
    return _counts(db, Incident.status, Incident.created_at.between(start, end))


def _series(db, time_column, group, start, end, interval) -> list[dict]:
    bucket = func.date_trunc(interval, time_column, "UTC").label("bucket")
    rows = db.execute(select(bucket, group.label("key"), func.count())
                      .where(time_column.between(start, end))
                      .group_by(text("bucket"), text("key")).order_by(text("bucket"), text("key")))
    return [{"time": t, "key": k, "count": n} for t, k, n in rows]


def activity(db, start: datetime, end: datetime, interval: str):
    return _series(db, SecurityEvent.event_time, SecurityEvent.category, start, end, interval)


def detection_trends(db, start, end, interval):
    return _series(db, Detection.first_event_at, Detection.severity, start, end, interval)


def top_sources(db, start, end, limit):
    rows = db.execute(select(EventSource.id, EventSource.name, func.count())
                      .join(SecurityEvent, SecurityEvent.source_id == EventSource.id)
                      .where(SecurityEvent.event_time.between(start, end))
                      .group_by(EventSource.id).order_by(func.count().desc(), EventSource.name).limit(limit))
    return [{"id": i, "name": name, "count": n} for i, name, n in rows]


def top_rules(db, start, end, limit):
    rows = db.execute(select(DetectionRule.id, DetectionRule.name, func.count())
                      .join(Detection, Detection.rule_id == DetectionRule.id)
                      .where(Detection.first_event_at.between(start, end))
                      .group_by(DetectionRule.id).order_by(func.count().desc(), DetectionRule.name).limit(limit))
    return [{"id": i, "name": name, "count": n} for i, name, n in rows]


def mitre_distribution(db, start, end):
    rows = db.execute(text("""
        select m->>'technique_id' as technique_id, m->>'technique' as technique, m->'tactics' as tactics,
               count(distinct d.id) as count
        from detections d, jsonb_array_elements(d.mitre) m
        where d.first_event_at between :start and :end
        group by 1, 2, 3 order by count desc, technique_id"""), {"start": start, "end": end})
    return [dict(r._mapping) for r in rows]
