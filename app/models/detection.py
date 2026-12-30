import uuid
from datetime import datetime

from sqlalchemy import Column, ForeignKey, Index, String, Table, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, IdMixin, TimestampMixin, utcnow
from app.models.events import SecurityEvent


class DetectionRule(IdMixin, TimestampMixin, Base):
    __tablename__ = "detection_rules"
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(150))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(default=True)
    definition: Mapped[dict] = mapped_column(JSONB)  # validated by app.detection.definition
    mitre: Mapped[list] = mapped_column(JSONB, default=list)
    version: Mapped[int] = mapped_column(default=1)


detection_events = Table(
    "detection_events", Base.metadata,
    Column("detection_id", ForeignKey("detections.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True, index=True),
)


class Detection(IdMixin, Base):
    """A suspicious indicator produced by a rule. Not proof that an attack occurred."""
    __tablename__ = "detections"
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("detection_rules.id"))
    rule_version: Mapped[int]
    group_key: Mapped[str] = mapped_column(String(64))
    group_values: Mapped[dict] = mapped_column(JSONB)
    severity: Mapped[str] = mapped_column(String(16))
    explanation: Mapped[str] = mapped_column(Text)
    mitre: Mapped[list] = mapped_column(JSONB, default=list)  # snapshot at detection time
    event_count: Mapped[int]
    first_event_at: Mapped[datetime]
    last_event_at: Mapped[datetime]
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alerts.id"), index=True)
    rule: Mapped[DetectionRule] = relationship()
    events: Mapped[list[SecurityEvent]] = relationship(secondary=detection_events, viewonly=True,
                                                       order_by=SecurityEvent.event_time)
    __table_args__ = (Index("ix_detections_rule_group", "rule_id", "group_key", "last_event_at"),)
