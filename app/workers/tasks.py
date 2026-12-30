"""Celery tasks. Thin wrappers: the logic lives in app.services."""
import uuid
from datetime import timedelta

from sqlalchemy import or_, select

from app.core.config import get_settings
from app.db.session import session_factory
from app.models import SecurityEvent, utcnow
from app.services import search
from app.services.processing import process_events
from app.workers.celery_app import celery_app

SWEEP_BATCH = 500


@celery_app.task(name="sentinelops.process", bind=True, max_retries=5)
def process_events_task(self, ids: list[str]) -> None:
    keys = [uuid.UUID(i) for i in ids]
    try:
        with session_factory()() as db:
            result = process_events(db, keys)
            index_batch(db, SecurityEvent.id.in_(keys))
    except Exception as exc:
        raise self.retry(exc=exc, countdown=min(2**self.request.retries * 5, 300)) from exc
    if result["failed"]:
        raise self.retry(args=[[str(i) for i in result["failed"]]],
                         countdown=min(2**self.request.retries * 5, 300))


@celery_app.task(name="sentinelops.sweep")
def sweep() -> None:
    """Recover events whose task was never queued or was lost, and catch up indexing."""
    with session_factory()() as db:
        ids = db.scalars(select(SecurityEvent.id).where(
            SecurityEvent.processing_status != "processed",
            SecurityEvent.attempts < get_settings().max_processing_attempts,
            or_(SecurityEvent.received_at < utcnow() - timedelta(seconds=30),
                SecurityEvent.processing_status == "failed"),
        ).order_by(SecurityEvent.event_time).limit(SWEEP_BATCH)).all()
        if ids:
            process_events(db, ids)
        index_batch(db, SecurityEvent.indexed_at.is_(None))


def index_batch(db, condition) -> None:
    if search.client() is None:
        return
    events = db.scalars(select(SecurityEvent).where(condition, SecurityEvent.indexed_at.is_(None))
                        .limit(SWEEP_BATCH)).all()
    done = search.index_events(events)
    for event in events:
        if str(event.id) in done:
            event.indexed_at = utcnow()
    db.commit()
