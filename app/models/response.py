"""Alerts, incidents, notes and their histories."""
import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, Column, ForeignKey, Index, String, Table, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, IdMixin, TimestampMixin, utcnow
from app.models.detection import Detection, DetectionRule
from app.models.identity import User

OPEN_ALERT_STATUSES = ("new", "acknowledged", "investigating")


class Alert(IdMixin, TimestampMixin, Base):
    __tablename__ = "alerts"
    rule_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("detection_rules.id"), index=True)
    dedup_key: Mapped[str] = mapped_column(String(160))
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="new", index=True)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), index=True)
    entities: Mapped[dict] = mapped_column(JSONB, default=dict)
    occurrence_count: Mapped[int] = mapped_column(default=1)
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    version: Mapped[int] = mapped_column(default=1)
    is_synthetic: Mapped[bool] = mapped_column(default=False)
    rule: Mapped[DetectionRule] = relationship()
    assignee: Mapped[User | None] = relationship()
    detections: Mapped[list[Detection]] = relationship(order_by=Detection.created_at)
    __table_args__ = (Index("uq_alerts_open_dedup", "dedup_key", unique=True,
                            postgresql_where=text("status in ('new','acknowledged','investigating')")),)


class AlertHistory(IdMixin, Base):
    __tablename__ = "alert_history"
    alert_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(32))
    details: Mapped[dict] = mapped_column(JSONB, default=dict)


incident_alerts = Table(
    "incident_alerts", Base.metadata,
    Column("incident_id", ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("alert_id", ForeignKey("alerts.id"), primary_key=True, index=True),
)


class Incident(IdMixin, TimestampMixin, Base):
    __tablename__ = "incidents"
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    classification: Mapped[str] = mapped_column(String(16), default="suspected")
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), index=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    closed_at: Mapped[datetime | None]
    version: Mapped[int] = mapped_column(default=1)
    alerts: Mapped[list[Alert]] = relationship(secondary=incident_alerts, order_by=Alert.first_seen)


class IncidentActivity(IdMixin, Base):
    __tablename__ = "incident_activities"
    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    action: Mapped[str] = mapped_column(String(32))
    details: Mapped[dict] = mapped_column(JSONB, default=dict)


class InvestigationNote(IdMixin, Base):
    __tablename__ = "investigation_notes"
    alert_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    __table_args__ = (CheckConstraint("(alert_id is null) <> (incident_id is null)", name="one_parent"),)
