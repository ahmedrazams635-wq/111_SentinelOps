"""Detections, alerts and incidents."""
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.events import EventSummary, Severity

AlertStatus = Literal["new", "acknowledged", "investigating", "resolved", "false_positive"]
IncidentStatus = Literal["open", "investigating", "contained", "resolved", "closed"]
Classification = Literal["suspected", "confirmed", "not_an_incident"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Orm(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class DetectionOut(Orm):
    id: uuid.UUID
    rule_id: uuid.UUID
    rule_version: int
    severity: str
    explanation: str
    group_values: dict[str, Any]
    mitre: list[dict[str, Any]]
    event_count: int
    first_event_at: datetime
    last_event_at: datetime
    created_at: datetime
    alert_id: uuid.UUID | None


class DetectionDetail(DetectionOut):
    events: list[EventSummary]
    events_truncated: bool


class AlertOut(Orm):
    id: uuid.UUID
    rule_id: uuid.UUID
    title: str
    description: str
    severity: str
    status: str
    assignee_id: uuid.UUID | None
    entities: dict[str, Any]
    occurrence_count: int
    first_seen: datetime
    last_seen: datetime
    version: int
    is_synthetic: bool
    created_at: datetime
    updated_at: datetime


class NoteOut(Orm):
    id: uuid.UUID
    author_id: uuid.UUID
    body: str
    created_at: datetime


class HistoryOut(Orm):
    id: uuid.UUID
    actor_id: uuid.UUID | None
    action: str
    details: dict[str, Any]
    created_at: datetime


class AlertDetail(AlertOut):
    detections: list[DetectionOut]
    notes: list[NoteOut]
    history: list[HistoryOut]
    allowed_statuses: list[str]


class StatusIn(Strict):
    status: AlertStatus
    reason: str | None = Field(None, max_length=1000)
    version: int | None = None


class AssignIn(Strict):
    assignee_id: uuid.UUID | None
    version: int | None = None


class NoteIn(Strict):
    body: str = Field(min_length=1, max_length=5000)


class IncidentCreate(Strict):
    title: str = Field(min_length=3, max_length=255)
    description: str = Field("", max_length=5000)
    severity: Severity | None = None
    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)


class IncidentUpdate(Strict):
    status: IncidentStatus | None = None
    severity: Severity | None = None
    classification: Classification | None = None
    assignee_id: uuid.UUID | None = None  # send null explicitly to unassign
    reason: str | None = Field(None, max_length=1000)
    version: int | None = None


class AlertIdsIn(Strict):
    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)


class IncidentOut(Orm):
    id: uuid.UUID
    title: str
    description: str
    severity: str
    status: str
    classification: str
    assignee_id: uuid.UUID | None
    created_by: uuid.UUID
    closed_at: datetime | None
    version: int
    created_at: datetime
    updated_at: datetime


class IncidentDetail(IncidentOut):
    alerts: list[AlertOut]
    notes: list[NoteOut]
    allowed_statuses: list[str]


class TimelineItem(BaseModel):
    time: datetime
    kind: Literal["activity", "note", "alert", "event"]
    id: uuid.UUID
    summary: str
    actor_id: uuid.UUID | None
    details: dict[str, Any]
