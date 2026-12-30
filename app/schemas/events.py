import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

Category = Literal["authentication", "authorization", "endpoint", "network", "firewall",
                   "application", "cloud", "system", "admin"]
Severity = Literal["informational", "low", "medium", "high", "critical"]


class EventIn(BaseModel):
    """Accepted structured event. Unknown top-level fields are rejected; use `metadata`."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: str | None = Field(None, min_length=1, max_length=128)
    timestamp: str | int | float | None = None
    category: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\- ]+$")
    outcome: str | None = Field(None, max_length=32)
    severity: str | int | None = None
    description: str | None = Field(None, max_length=2000)
    user: str | None = Field(None, max_length=255)
    host: str | None = Field(None, max_length=255)
    src_ip: IPvAnyAddress | None = None
    dst_ip: IPvAnyAddress | None = None
    dst_port: int | None = Field(None, ge=0, le=65535)
    resource: str | None = Field(None, max_length=512)
    process: str | None = Field(None, max_length=255)
    privileged: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class BatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Items are validated one by one so a bad record does not reject the batch.
    events: list[dict[str, Any]] = Field(min_length=1)


class SyslogIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lines: list[str] = Field(min_length=1)


class ItemResult(BaseModel):
    index: int
    status: Literal["accepted", "duplicate", "rejected"]
    id: uuid.UUID | None = None
    errors: list[dict[str, Any]] | None = None


class IngestResult(BaseModel):
    accepted: int
    duplicates: int
    rejected: int
    queued: bool
    results: list[ItemResult]


class EventSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    source_id: uuid.UUID
    source_type: str
    external_id: str | None
    event_time: datetime
    received_at: datetime
    time_inferred: bool
    category: str
    action: str
    outcome: str
    severity: str
    description: str
    username: str | None
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    host: str | None
    resource: str | None
    process: str | None
    privileged: bool
    off_hours: bool
    processing_status: str
    is_synthetic: bool


class EventDetail(EventSummary):
    normalized: dict[str, Any]
    enrichment: dict[str, Any]
    raw: dict[str, Any] | None  # hidden from roles without events:raw
    attempts: int
    last_error: str | None
