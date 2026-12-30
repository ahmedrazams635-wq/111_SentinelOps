"""Tests run against a real, disposable PostgreSQL database (JSONB, ON CONFLICT and
advisory locks cannot be faithfully mocked). Set TEST_DATABASE_URL to a database whose
name ends in `_test`: its contents are destroyed. Without it, database tests are SKIPPED.
"""
import os
import secrets
from datetime import UTC, datetime

import pytest

TEST_URL = os.environ.get("TEST_DATABASE_URL", "")
if TEST_URL and not TEST_URL.split("?")[0].endswith("_test"):
    raise RuntimeError("TEST_DATABASE_URL must name a database ending in _test")

os.environ.update(
    DATABASE_URL=TEST_URL or "postgresql+psycopg://unset@localhost:1/unset_test",
    REDIS_URL=os.environ.get("TEST_REDIS_URL", "redis://localhost:1/0"),
    JWT_SECRET=secrets.token_hex(32), PROCESSING_MODE="inline", ENVIRONMENT="test", OPENSEARCH_URL="",
    RATE_LIMIT_LOGIN_PER_MINUTE="1000", RATE_LIMIT_API_PER_MINUTE="100000",
    RATE_LIMIT_INGEST_PER_MINUTE="100000", BUSINESS_HOURS_START_UTC="0", BUSINESS_HOURS_END_UTC="24",
)

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.core import ratelimit, security  # noqa: E402
from app.db.session import get_engine, session_factory  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Base, EventSource, User  # noqa: E402
from app.services.bootstrap import seed_reference_data  # noqa: E402

PASSWORD = "Test-" + secrets.token_urlsafe(16) + "9!"
_HASH = security.hash_password(PASSWORD)


def pytest_collection_modifyitems(items):
    if not TEST_URL:
        skip = pytest.mark.skip(reason="TEST_DATABASE_URL not set: PostgreSQL required")
        for item in items:
            if "db" in item.fixturenames:
                item.add_marker(skip)


@pytest.fixture(scope="session")
def _schema():
    from alembic import command
    from alembic.config import Config

    with get_engine().begin() as conn:
        conn.execute(text("drop schema public cascade; create schema public"))
    command.upgrade(Config("alembic.ini"), "head")


@pytest.fixture
def db(_schema):
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    with get_engine().begin() as conn:
        conn.execute(text("alter table audit_logs disable trigger user"))
        conn.execute(text(f"truncate {tables} cascade"))
        conn.execute(text("alter table audit_logs enable trigger user"))
    ratelimit.reset_local()
    try:
        ratelimit.redis_client().flushdb()
    except Exception:
        pass
    with session_factory()() as session:
        seed_reference_data(session)
        yield session


@pytest.fixture
def client(db):
    with TestClient(create_app()) as c:
        yield c


@pytest.fixture
def make_user(db):
    def factory(role="soc_analyst", email=None):
        user = User(email=email or f"{role}-{secrets.token_hex(3)}@example.com", full_name=role,
                    role=role, password_hash=_HASH)
        db.add(user)
        db.commit()
        return user
    return factory


@pytest.fixture
def auth(client, make_user):
    """auth(role) -> Authorization headers for a fresh user of that role."""
    def factory(role="soc_analyst", user=None):
        user = user or make_user(role)
        r = client.post("/api/v1/auth/login", json={"email": user.email, "password": PASSWORD})
        assert r.status_code == 200, r.text
        return {"Authorization": f"Bearer {r.json()['access_token']}"}
    return factory


@pytest.fixture
def make_source(db):
    def factory(name=None, **kwargs):
        key, key_id, key_hash = security.new_api_key()
        source = EventSource(name=name or f"test-{key_id}", source_type="authentication",
                             key_id=key_id, key_hash=key_hash, **kwargs)
        db.add(source)
        db.commit()
        return source, {"X-API-Key": key}
    return factory


@pytest.fixture
def now():
    return datetime.now(UTC).replace(microsecond=0)
