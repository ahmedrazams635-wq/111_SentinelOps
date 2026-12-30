import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr, field_validator

RoleName = Literal["security_admin", "soc_analyst", "incident_responder", "read_only"]


def check_password(v: SecretStr) -> SecretStr:
    raw = v.get_secret_value()
    classes = sum((any(c.islower() for c in raw), any(c.isupper() for c in raw),
                   any(c.isdigit() for c in raw), any(not c.isalnum() for c in raw)))
    if not 12 <= len(raw) <= 128 or classes < 3:
        raise ValueError("Password needs 12-128 characters from at least three of: lower, upper, digit, symbol")
    return v


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginIn(Strict):
    email: str = Field(max_length=254)
    password: SecretStr = Field(max_length=128)


class RefreshIn(Strict):
    refresh_token: str = Field(max_length=2048)


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class PasswordChangeIn(Strict):
    current_password: SecretStr = Field(max_length=128)
    new_password: SecretStr
    _strong = field_validator("new_password")(check_password)


class UserCreate(Strict):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=120)
    role: RoleName
    password: SecretStr
    _strong = field_validator("password")(check_password)


class UserUpdate(Strict):
    full_name: str | None = Field(None, min_length=1, max_length=120)
    role: RoleName | None = None
    is_active: bool | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    email: str
    full_name: str
    role: str
    is_active: bool
    locked_until: datetime | None
    last_login_at: datetime | None
    created_at: datetime


class MeOut(UserOut):
    permissions: list[str]


class UserRef(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    full_name: str
    role: str


class SessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    ip: str | None
    user_agent: str | None
