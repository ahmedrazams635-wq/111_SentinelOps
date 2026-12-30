"""Run detection for stored events, one transaction per event."""
import logging
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.detection.engine import DetectionEngine
from app.models import SecurityEvent, utcnow

log = logging.getLogger("sentinelops")


def process_events(db: Session, ids: list[uuid.UUID]) -> dict:
    ordered = db.scalars(select(SecurityEvent.id).where(SecurityEvent.id.in_(ids))
                         .order_by(SecurityEvent.event_time, SecurityEvent.id)).all()
    db.commit()
    engine = DetectionEngine(db)
    done, failed = [], []
    for event_id in ordered:
        try:
            event = db.scalar(
                select(SecurityEvent).where(
                    SecurityEvent.id == event_id,
                    SecurityEvent.processing_status != "processed",
                    SecurityEvent.attempts < get_settings().max_processing_attempts,
                ).with_for_update(skip_locked=True))
            if event is None:
                db.rollback()
                continue
            engine.evaluate(event)
            event.processing_status, event.processed_at, event.last_error = "processed", utcnow(), None
            event.attempts += 1
            db.commit()
            done.append(event_id)
        except Exception as exc:
            db.rollback()
            event = db.get(SecurityEvent, event_id)
            event.processing_status, event.last_error = "failed", type(exc).__name__
            event.attempts += 1
            db.commit()
            failed.append(event_id)
            log.exception("event_processing_failed", extra={"event_id": str(event_id)})
    return {"processed": done, "failed": failed}
