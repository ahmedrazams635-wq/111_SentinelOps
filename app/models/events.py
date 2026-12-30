import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Index, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, IdMixin, utcnow
from app.models.identity import EventSource


class SecurityEvent(IdMixin, Base):
    __tablename__ = "security_events"
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("event_sources.id"))
    source_type: Mapped[str] = mapped_column(String(32))
    external_id: Mapped[str | None] = mapped_column(String(128))
    fingerprint: Mapped[str] = mapped_column(String(64))
    event_time: Mapped[datetime]
    received_at: Mapped[datetime] = mapped_column(default=utcnow)
    time_inferred: Mapped[bool] = mapped_column(default=False)
    category: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(Text)
    username: Mapped[str | None] = mapped_column(String(255))
    src_ip: Mapped[str | None] = mapped_column(String(45))
    dst_ip: Mapped[str | None] = mapped_column(String(45))
    dst_port: Mapped[int | None]
    host: Mapped[str | None] = mapped_column(String(255))
    resource: Mapped[str | None] = mapped_column(String(512))
    process: Mapped[str | None] = mapped_column(String(255))
    privileged: Mapped[bool] = mapped_column(default=False)
    off_hours: Mapped[bool] = mapped_column(default=False)
    normalized: Mapped[dict] = mapped_column(JSONB)
    enrichment: Mapped[dict] = mapped_column(JSONB, default=dict)
    raw: Mapped[dict] = mapped_column(JSONB)
    processing_status: Mapped[str] = mapped_column(String(16), default="pending")
    attempts: Mapped[int] = mapped_column(default=0)
    last_error: Mapped[str | None] = mapped_column(String(200))
    processed_at: Mapped[datetime | None]
    indexed_at: Mapped[datetime | None]
    is_synthetic: Mapped[bool] = mapped_column(default=False)
    source: Mapped[EventSource] = relationship()

    __table_args__ = (
        UniqueConstraint("source_id", "fingerprint"),
        Index("ix_events_time", "event_time"),
        Index("ix_events_category_time", "category", "event_time"),
        Index("ix_events_action_time", "action", "event_time"),
        Index("ix_events_user_time", "username", "event_time"),
        Index("ix_events_srcip_time", "src_ip", "event_time"),
        Index("ix_events_unprocessed", "received_at",
              postgresql_where=text("processing_status <> 'processed'")),
    )


class IngestionFailure(IdMixin, Base):
    __tablename__ = "ingestion_failures"
    source_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("event_sources.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    errors: Mapped[list] = mapped_column(JSONB)
    payload: Mapped[dict] = mapped_column(JSONB)  # sanitized and redacted
