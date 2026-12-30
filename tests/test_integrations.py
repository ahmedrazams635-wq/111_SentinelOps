"""Syslog parsing, OpenSearch adapter (MOCKED), logging and API contract."""
import json
import logging
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from opensearchpy.exceptions import ConnectionError as OSConnectionError

from app.core.errors import Unavailable
from app.core.logging import JsonFormatter
from app.ingestion.syslog import SyslogError, parse
from app.models import SecurityEvent
from app.services import search
from tests.helpers import login_event, send

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def test_rfc3164_ssh_failure():
    e = parse("<38>Jun  1 11:59:00 syn-web-01 sshd[812]: Failed password for invalid user bob "
              "from 203.0.113.7 port 5222 ssh2", NOW)
    assert (e["category"], e["outcome"], e["user"], e["src_ip"], e["host"]) == \
        ("authentication", "failure", "bob", "203.0.113.7", "syn-web-01")


def test_rfc5424_json_body_cannot_override_host_or_time():
    body = json.dumps({"category": "firewall", "action": "deny", "host": "spoofed", "dst_port": 22})
    e = parse(f"<134>1 2026-06-01T11:00:00Z fw-01 filter - - - {body}", NOW)
    assert (e["category"], e["host"], e["dst_port"], e["timestamp"]) == \
        ("firewall", "fw-01", 22, "2026-06-01T11:00:00Z")


def test_year_rollover():
    e = parse("<38>Dec 31 23:00:00 h app: hello", datetime(2027, 1, 1, 1, tzinfo=UTC))
    assert e["timestamp"].startswith("2026-12-31")


@pytest.mark.parametrize("line", ["", "no priority", "<999>x", "<13>garbage", "<13>1 a b c d e - {bad"])
def test_bad_syslog(line):
    with pytest.raises(SyslogError):
        parse(line, NOW)


def test_syslog_http_endpoint_and_peer_allowlist(client, make_source, db):
    from app.ingestion.syslog_server import handle
    make_source(syslog_ips=["192.0.2.10"])
    _, key = make_source()
    line = "<38>1 - syn-host sshd - - - Accepted password for bob from 192.0.2.3 port 1 ssh2"
    r = client.post("/api/v1/events/syslog", headers=key, json={"lines": [line, "junk"]})
    assert (r.json()["accepted"], r.json()["rejected"]) == (1, 1)
    assert handle("192.0.2.10", [line.replace("bob", "carol")]) == 1
    assert handle("192.0.2.99", [line]) == 0


@pytest.fixture
def events(db, make_source, now):
    source, _ = make_source()
    send(db, source, [login_event(now, metadata={"note": "raw-only-value"})])
    return db.query(SecurityEvent).all()


def test_indexing_excludes_raw_payload(events, monkeypatch):
    captured = []

    def bulk(client, actions, **kwargs):
        captured.extend(actions)
        return len(captured), []
    monkeypatch.setattr(search.helpers, "bulk", bulk)
    fake = MagicMock()
    fake.indices.exists.return_value = False
    assert search.index_events(events, fake) == {str(events[0].id)}
    fake.indices.create.assert_called_once()
    assert "raw-only-value" not in json.dumps(captured)
    assert set(captured[0]["_source"]) == set(search.MAPPING["mappings"]["properties"])


def test_search_outage_is_contained(events):
    fake = MagicMock()
    fake.indices.exists.side_effect = OSConnectionError("N/A", "down", None)
    assert search.index_events(events, fake) == set()
    fake.search.side_effect = OSConnectionError("N/A", "down", None)
    with pytest.raises(Unavailable):
        search.search("x", 1, 10, None, None, fake)


def test_search_query_is_parameterized():
    fake = MagicMock()
    fake.search.return_value = {"hits": {"hits": [{"_source": {"id": "1"}}], "total": {"value": 1}}}
    items, total = search.search('*) OR _exists_:x', 2, 10, "cloud", None, fake)
    body = fake.search.call_args.kwargs["body"]
    assert total == 1 and body["from"] == 10
    assert body["query"]["bool"]["must"][0]["simple_query_string"]["query"] == '*) OR _exists_:x'
    assert body["query"]["bool"]["filter"] == [{"term": {"category": "cloud"}}]


def test_logs_never_contain_payloads(client, make_source, now, capsys):
    logger = logging.getLogger("sentinelops")
    records = []
    handler = logging.Handler()
    handler.emit = lambda r: records.append(JsonFormatter().format(r))
    logger.addHandler(handler)
    try:
        _, key = make_source()
        client.post("/api/v1/events", headers=key,
                    json=login_event(now, user="zz-private.syn", description="zz-sensitive"))
        client.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "zz-password"})
    finally:
        logger.removeHandler(handler)
    text = "\n".join(records)
    assert records and "zz-" not in text and key["X-API-Key"] not in text


def test_health_openapi_and_error_shape(client):
    assert client.get("/health/live").json() == {"status": "ok"}
    ready = client.get("/health/ready")
    assert ready.json()["checks"]["database"] == "ok" and ready.json()["checks"]["opensearch"] == "disabled"
    paths = client.get("/openapi.json").json()["paths"]
    for group in ("auth", "users", "sources", "events", "detections", "rules", "alerts", "incidents",
                  "analytics", "audit"):
        assert any(p.startswith(f"/api/v1/{group}") for p in paths), group
    r = client.get("/api/v1/nothing")
    assert r.status_code == 404 and r.json()["error"]["request_id"] == r.headers["x-request-id"]


def test_weak_jwt_secret_is_refused():
    from pydantic import ValidationError

    from app.core.config import Settings
    with pytest.raises(ValidationError):
        Settings(database_url="x", jwt_secret="short", _env_file=None)
