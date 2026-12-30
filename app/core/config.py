"""Environment-driven settings. No secret has a usable default."""
from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    environment: str = "development"
    database_url: str
    redis_url: str = "redis://localhost:6379/0"

    jwt_secret: SecretStr
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    max_failed_logins: int = 5
    lockout_minutes: int = 15

    opensearch_url: str = ""  # empty disables indexing and search
    opensearch_user: str = ""
    opensearch_password: SecretStr = SecretStr("")
    opensearch_index: str = "sentinelops-events"
    opensearch_verify_certs: bool = True

    processing_mode: str = Field("celery", pattern="^(celery|inline)$")
    max_processing_attempts: int = 5

    max_body_bytes: int = 1_048_576
    max_batch_size: int = 500
    rate_limit_login_per_minute: int = 10
    rate_limit_ingest_per_minute: int = 600
    rate_limit_api_per_minute: int = 300

    max_event_age_days: int = 365
    max_future_skew_seconds: int = 300
    business_hours_start_utc: int = Field(6, ge=0, le=23)
    business_hours_end_utc: int = Field(20, ge=1, le=24)

    cors_origins: str = "http://localhost:5173"
    syslog_host: str = "127.0.0.1"
    syslog_port: int = 5514

    @field_validator("jwt_secret")
    @classmethod
    def strong_secret(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters")
        return v

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip() and o.strip() != "*"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
