"""Rule evaluation, time-window correlation and detection de-duplication.

Independent of FastAPI: it needs only a SQLAlchemy session and stored events.
"""
import json
import logging
from datetime import timedelta
from string import Template

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.security import sha256
from app.detection.conditions import matches, sql_filter
from app.detection.definition import Definition
from app.models import (
    OPEN_ALERT_STATUSES,
    Alert,
    Detection,
    DetectionRule,
    SecurityEvent,
    detection_events,
)
from app.services.alerts import raise_alert

log = logging.getLogger("sentinelops")
MAX_WINDOW_EVENTS = 5000
SEVERITIES = ["informational", "low", "medium", "high", "critical"]


class DetectionEngine:
    def __init__(self, db: Session):
        self.db = db

    def evaluate(self, event: SecurityEvent) -> list[Detection]:
        """Caller owns the transaction."""
        rules = self.db.scalars(select(DetectionRule).where(DetectionRule.enabled)
                                .order_by(DetectionRule.key)).all()
        found = []
        for rule in rules:
            d = Definition.model_validate(rule.definition)
            if not (matches(event, d.conditions) or (d.type == "sequence" and matches(event, d.then_conditions))):
                continue
            values = {f: getattr(event, f) for f in d.group_by}
            # Aggregation needs every group field; a single-event rule must still fire.
            if d.type != "match" and any(v is None for v in values.values()):
                continue
            if d.type == "match" and all(v is None for v in values.values()):
                values = {"event": str(event.id)}
            group_key = sha256(json.dumps(values, sort_keys=True, default=str))
            # Serialize workers touching the same rule and group until commit.
            self.db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(f"{rule.id}:{group_key}", 0))))
            events = self._correlate(rule, d, event, group_key)
            if events:
                found.append(self._record(rule, d, values, group_key, events))
        return found

    def _window(self, rule, d: Definition, event, group_key, condition) -> list[SecurityEvent]:
        span = timedelta(seconds=d.window_seconds)
        # Evidence already attached to a closed alert cannot trigger a second time.
        closed = (select(detection_events.c.event_id)
                  .join(Detection, Detection.id == detection_events.c.detection_id)
                  .join(Alert, Alert.id == Detection.alert_id)
                  .where(Detection.rule_id == rule.id, Detection.group_key == group_key,
                         Alert.status.not_in(OPEN_ALERT_STATUSES)))
        query = select(SecurityEvent).where(
            condition, SecurityEvent.event_time.between(event.event_time - span, event.event_time + span),
            SecurityEvent.id.not_in(closed))
        for f in d.group_by:
            query = query.where(getattr(SecurityEvent, f) == getattr(event, f))
        return list(self.db.scalars(query.order_by(SecurityEvent.event_time.desc()).limit(MAX_WINDOW_EVENTS)))[::-1]

    def _correlate(self, rule, d: Definition, event, group_key) -> list[SecurityEvent]:
        """Events that satisfy the rule and include `event`, or []. Looks both
        before and after the event so late arrivals still correlate."""
        if d.type == "match":
            return [event]
        span = timedelta(seconds=d.window_seconds)
        hits: dict = {}
        if d.type == "sequence":
            first = self._window(rule, d, event, group_key, sql_filter(d.conditions))
            then = self._window(rule, d, event, group_key, sql_filter(d.then_conditions))
            for last in then:
                before = [e for e in first if last.event_time - span <= e.event_time < last.event_time]
                if len(before) >= d.threshold and (last.id == event.id or any(e.id == event.id for e in before)):
                    hits.update({e.id: e for e in [*before, last]})
        else:
            events = self._window(rule, d, event, group_key, sql_filter(d.conditions))
            start = 0
            for end, current in enumerate(events):
                while current.event_time - events[start].event_time > span:
                    start += 1
                window = events[start:end + 1]
                size = (len({getattr(e, d.distinct_field) for e in window} - {None})
                        if d.type == "distinct" else len(window))
                if size >= d.threshold and any(e.id == event.id for e in window):
                    hits.update({e.id: e for e in window})
        return sorted(hits.values(), key=lambda e: (e.event_time, e.id))

    def _record(self, rule, d: Definition, values, group_key, events) -> Detection:
        first, last = events[0].event_time, events[-1].event_time
        gap = timedelta(seconds=d.suppression_seconds)
        detection = None
        if "event" not in values:
            detection = self.db.scalar(
                select(Detection).join(Alert, Alert.id == Detection.alert_id).where(
                    Detection.rule_id == rule.id, Detection.group_key == group_key,
                    Alert.status.in_(OPEN_ALERT_STATUSES),
                    Detection.last_event_at >= first - gap, Detection.first_event_at <= last + gap,
                ).order_by(Detection.last_event_at.desc()).limit(1).with_for_update(of=Alert))
        is_new = detection is None
        severity = rule.severity
        if d.escalate_privileged and any(e.privileged for e in events):
            severity = SEVERITIES[min(SEVERITIES.index(severity) + 1, 4)]
        if is_new:
            detection = Detection(rule_id=rule.id, rule_version=rule.version, group_key=group_key,
                                  group_values=values, severity=severity, explanation="", mitre=rule.mitre,
                                  event_count=0, first_event_at=first, last_event_at=last)
            self.db.add(detection)
            self.db.flush()
        added = self.db.execute(
            insert(detection_events).values([{"detection_id": detection.id, "event_id": e.id} for e in events])
            .on_conflict_do_nothing().returning(detection_events.c.event_id)).all()
        if not added:
            return detection
        link = detection_events.c
        count, low, high = self.db.execute(
            select(func.count(), func.min(SecurityEvent.event_time), func.max(SecurityEvent.event_time))
            .select_from(detection_events).join(SecurityEvent, SecurityEvent.id == link.event_id)
            .where(link.detection_id == detection.id)).one()
        detection.event_count, detection.first_event_at, detection.last_event_at = count, low, high
        if SEVERITIES.index(severity) > SEVERITIES.index(detection.severity):
            detection.severity = severity
        distinct = len({getattr(e, d.distinct_field) for e in events} - {None}) if d.distinct_field else 0
        group_text = ", ".join(f"{k}={v}" for k, v in values.items()
                               if k != "event" and v is not None) or "a single event"
        text = Template(d.explanation).safe_substitute(
            count=count, distinct=distinct, window=d.window_seconds, group=group_text)
        detection.explanation = f"{text} This is a suspicious indicator, not a confirmed incident."
        self.db.flush()
        raise_alert(self.db, rule, detection, events, is_new)
        log.info("detection_recorded", extra={"rule": rule.key, "count": count})
        return detection
