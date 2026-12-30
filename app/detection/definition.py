"""The rule format. Rules are data: no code, no eval, only whitelisted fields."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

FieldName = Literal["category", "action", "outcome", "severity", "username", "src_ip", "dst_ip",
                    "dst_port", "host", "resource", "process", "source_type", "privileged", "off_hours"]
BOOL_FIELDS = {"privileged", "off_hours"}
INT_FIELDS = {"dst_port"}


class Condition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    field: FieldName
    op: Literal["eq", "ne", "in", "not_in", "contains", "startswith", "exists"]
    value: str | int | bool | list[str] | list[int] | None = None

    @model_validator(mode="after")
    def check_types(self):
        if self.op == "exists":
            if not isinstance(self.value, bool):
                raise ValueError("'exists' needs true or false")
            return self
        expected = bool if self.field in BOOL_FIELDS else int if self.field in INT_FIELDS else str
        if self.op in ("in", "not_in"):
            if not isinstance(self.value, list) or not self.value or len(self.value) > 100:
                raise ValueError("'in' needs a list of 1-100 values")
            values = self.value
        else:
            values = [self.value]
        if not all(type(v) is expected for v in values):
            raise ValueError(f"'{self.field}' values must be {expected.__name__}")
        if self.op in ("contains", "startswith") and expected is not str:
            raise ValueError(f"'{self.op}' applies to text fields only")
        return self


class Definition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["match", "threshold", "distinct", "sequence"]
    conditions: list[Condition] = Field(min_length=1, max_length=10)
    then_conditions: list[Condition] = Field(default_factory=list, max_length=10)  # sequence only
    group_by: list[FieldName] = Field(default_factory=list, max_length=3)
    window_seconds: int = Field(300, ge=1, le=86_400)
    threshold: int = Field(1, ge=1, le=1000)
    distinct_field: FieldName | None = None
    suppression_seconds: int = Field(900, ge=0, le=86_400)
    escalate_privileged: bool = False
    explanation: str = Field(max_length=500)  # $count $distinct $window $group

    @model_validator(mode="after")
    def check_shape(self):
        if (self.type == "distinct") != (self.distinct_field is not None):
            raise ValueError("distinct_field is required for, and only for, 'distinct' rules")
        if (self.type == "sequence") != bool(self.then_conditions):
            raise ValueError("then_conditions is required for, and only for, 'sequence' rules")
        if self.type != "match" and not self.group_by:
            raise ValueError("aggregating rules need group_by")
        if self.type == "match" and self.threshold != 1:
            raise ValueError("'match' rules fire on a single event")
        return self
