"""Sources, context entries, rules and audit records."""
import ipaddress
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

from app.detection.definition import Definition
from app.schemas.events import Category, Severity


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceCreate(Strict):
    name: str = Field(min_length=3, max_length=100, pattern=r"^[A-Za-z0-9_.\-]+$")
    source_type: Category
    description: str = Field("", max_length=500)
    allowed_categories: list[Category] = []
    syslog_ips: list[IPvAnyAddress] = Field(default_factory=list, max_length=20)


class SourceUpdate(Strict):
    description: str | None = Field(None, max_length=500)
    is_active: bool | None = None
    allowed_categories: list[Category] | None = None
    syslog_ips: list[IPvAnyAddress] | None = Field(None, max_length=20)


class SourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    source_type: str
    description: str
    is_active: bool
    is_synthetic: bool
    allowed_categories: list[str]
    syslog_ips: list[str]
    key_id: str
    last_seen_at: datetime | None
    created_at: datetime


class SourceWithKey(SourceOut):
    api_key: str = Field(description="Shown only once; store it securely")


class ContextIn(Strict):
    kind: Literal["identity", "host", "network"]
    key: str = Field(min_length=1, max_length=255)
    attributes: dict[str, str | bool | int] = Field(max_length=20)

    @model_validator(mode="after")
    def check_key(self):
        if self.kind == "network":
            self.key = str(ipaddress.ip_network(self.key, strict=False))
        else:
            self.key = self.key.lower()
        return self


class ContextOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    kind: str
    key: str
    attributes: dict[str, Any]


class MappingIn(Strict):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    rationale: str = Field(min_length=10, max_length=500)


class RuleCreate(Strict):
    key: str = Field(min_length=3, max_length=64, pattern=r"^[a-z0-9\-]+$")
    name: str = Field(min_length=3, max_length=150)
    description: str = Field(max_length=1000)
    severity: Severity
    enabled: bool = True
    definition: Definition
    mitre: list[MappingIn] = Field(default_factory=list, max_length=5)


class RuleUpdate(Strict):
    name: str | None = Field(None, min_length=3, max_length=150)
    description: str | None = Field(None, max_length=1000)
    severity: Severity | None = None
    enabled: bool | None = None
    definition: Definition | None = None
    mitre: list[MappingIn] | None = Field(None, max_length=5)


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    key: str
    name: str
    description: str
    severity: str
    enabled: bool
    definition: dict[str, Any]
    mitre: list[dict[str, Any]]
    version: int
    updated_at: datetime


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    created_at: datetime
    actor_id: uuid.UUID | None
    actor_label: str
    action: str
    target_type: str
    target_id: str | None
    details: dict[str, Any]
    ip: str | None


class FailureOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    source_id: uuid.UUID
    created_at: datetime
    errors: list[dict[str, Any]]
    payload: dict[str, Any]
