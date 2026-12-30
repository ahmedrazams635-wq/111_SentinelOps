"""Validate, normalize, de-duplicate, store and queue events."""
import json
import logging
import uuid
from datetime import UTC, datetime

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import Invalid, safe_validation_errors
from app.core.security import sha256
from app.models import EventSource, IngestionFailure, SecurityEvent
from app.schemas.events import EventIn, IngestResult, ItemResult
from app.services.normalization import Enricher, NormalizationError, normalize
from app.services.sanitize import sanitize

log = logging.getLogger("sentinelops")


def fingerprint(source_id: uuid.UUID, event: EventIn) -> str:
    """Source-supplied id wins. Otherwise identical content with a timestamp is a
    duplicate. With neither, two identical events cannot be told apart from a resend,
    so both are kept (dropping them would hide repeated failures)."""
    if event.event_id:
        basis = f"id:{event.event_id}"
    elif event.timestamp is not None:
        basis = "content:" + json.dumps(event.model_dump(mode="json"), sort_keys=True, default=str)
    else:
        basis = f"unique:{uuid.uuid4()}"
    return sha256(f"{source_id}|{basis}")


def ingest(db: Session, source: EventSource, items: list[dict], now: datetime | None = None) -> IngestResult:
    if len(items) > get_settings().max_batch_size:
        raise Invalid(f"Batch exceeds {get_settings().max_batch_size} events")
    now = now or datetime.now(UTC)
    enricher = Enricher(db)
    results: list[ItemResult] = []
    new_ids: list[uuid.UUID] = []
    for index, item in enumerate(items):
        payload: dict = {}
        try:
            payload = sanitize(item)
            event = EventIn.model_validate(item)
            values = normalize(event, source, enricher, now)
        except (ValidationError, NormalizationError, Invalid) as exc:
            if isinstance(exc, ValidationError):
                errors = safe_validation_errors(exc.errors(include_url=False))
            elif isinstance(exc, NormalizationError):
                errors = exc.errors
            else:
                errors = [{"field": "", "type": "payload", "message": exc.message}]
            db.add(IngestionFailure(source_id=source.id, errors=errors, payload=payload))
            results.append(ItemResult(index=index, status="rejected", errors=errors))
            continue
        values.update(
            id=uuid.uuid4(), source_id=source.id, source_type=source.source_type,
            external_id=sanitize(event.event_id) if event.event_id else None,
            fingerprint=fingerprint(source.id, event), raw=payload,
            is_synthetic=source.is_synthetic, received_at=now,
        )
        # The unique constraint makes de-duplication safe under concurrent resends.
        stmt = insert(SecurityEvent).values(**values).on_conflict_do_nothing(
            index_elements=["source_id", "fingerprint"]).returning(SecurityEvent.id)
        inserted = db.execute(stmt).scalar_one_or_none()
        if inserted:
            new_ids.append(inserted)
            results.append(ItemResult(index=index, status="accepted", id=inserted))
        else:
            existing = db.scalar(select(SecurityEvent.id).where(
                SecurityEvent.source_id == source.id, SecurityEvent.fingerprint == values["fingerprint"]))
            results.append(ItemResult(index=index, status="duplicate", id=existing))
    source.last_seen_at = now
    db.commit()

    queued = dispatch(db, new_ids)
    counts = {s: sum(r.status == s for r in results) for s in ("accepted", "duplicate", "rejected")}
    log.info("events_ingested", extra={"source_id": str(source.id), "count": counts["accepted"]})
    return IngestResult(accepted=counts["accepted"], duplicates=counts["duplicate"],
                        rejected=counts["rejected"], queued=queued, results=results)


def dispatch(db: Session, ids: list[uuid.UUID]) -> bool:
    """Hand stored events to the processor. Failure is not fatal: they stay 'pending'
    and the periodic sweep picks them up."""
    if not ids:
        return False
    if get_settings().processing_mode == "inline":
        from app.services.processing import process_events
        process_events(db, ids)
        return False
    try:
        from app.workers.tasks import process_events_task
        process_events_task.apply_async(args=[[str(i) for i in ids]], retry=False)
        return True
    except Exception as exc:  # broker errors come from several libraries
        log.warning("queue_unavailable", extra={"error_type": type(exc).__name__, "count": len(ids)})
        return False
