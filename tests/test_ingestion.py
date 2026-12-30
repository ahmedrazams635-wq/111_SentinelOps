import json
from datetime import timedelta

import pytest

from app.models import IngestionFailure, SecurityEvent
from app.services.normalization import classify_ip, normalize_severity
from tests.helpers import login_event, send

API = "/api/v1/events"


def test_single_event_is_normalized_and_raw_preserved(client, make_source, db, now):
    _, key = make_source()
    event = {"timestamp": (now + timedelta(hours=5)).isoformat().replace("+00:00", "+05:00"),
             "category": "AUTH", "action": "User Login", "outcome": "Denied", "severity": "WARN",
             "user": "Alice.SYN", "src_ip": "203.0.113.5", "metadata": {"custom": 1}}
    r = client.post(API, json=event, headers=key)
    assert r.status_code == 202, r.text
    stored = db.get(SecurityEvent, r.json()["results"][0]["id"])
    assert (stored.category, stored.action, stored.outcome, stored.severity, stored.username) == \
        ("authentication", "user_login", "failure", "medium", "alice.syn")
    assert stored.event_time == now
    assert stored.raw == event
    assert stored.enrichment["src_ip"]["scope"] == "documentation"
    assert stored.processing_status == "processed"


def test_duplicate_is_detected(client, make_source, now):
    _, key = make_source()
    event = login_event(now, event_id="abc-1")
    assert client.post(API, json=event, headers=key).status_code == 202
    second = client.post(API, json=event, headers=key)
    assert second.status_code == 200 and second.json()["duplicates"] == 1


def test_identical_events_without_id_or_time_are_both_kept(make_source, db):
    source, _ = make_source()
    event = {"category": "authentication", "action": "login", "outcome": "failure", "user": "a.syn"}
    assert send(db, source, [event, dict(event)]).accepted == 2


def test_batch_partial_failure_records_redacted_failure(client, make_source, db, now):
    _, key = make_source()
    bad = {**login_event(now), "category": "nonsense", "metadata": {"password": "hunter2"}}
    r = client.post(f"{API}/batch", json={"events": [login_event(now), bad]}, headers=key)
    assert r.status_code == 202 and (r.json()["accepted"], r.json()["rejected"]) == (1, 1)
    failure = db.query(IngestionFailure).one()
    assert "hunter2" not in json.dumps(failure.payload)


def test_secrets_are_redacted_in_stored_payload(make_source, db, now):
    source, _ = make_source()
    send(db, source, [login_event(now, description="retry password=hunter2 failed",
                                  metadata={"Authorization": "Bearer abc", "nested": {"api_key": "k"}})])
    stored = db.query(SecurityEvent).one()
    blob = json.dumps([stored.raw, stored.description, stored.normalized])
    assert "hunter2" not in blob and "Bearer abc" not in blob and '"k"' not in blob


@pytest.mark.parametrize("mutation", [
    {"timestamp": "yesterday"}, {"timestamp": "1999-01-01T00:00:00Z"}, {"timestamp": "2999-01-01T00:00:00Z"},
    {"timestamp": 1e30}, {"src_ip": "999.1.1.1"}, {"dst_port": 70000}, {"severity": "apocalyptic"},
    {"severity": 99}, {"action": "a; drop table users"}, {"unexpected": 1}, {"user": "x" * 300},
    {"metadata": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {}}}}}}}}},
    {"metadata": {str(i): i for i in range(101)}}, {"metadata": "not-an-object"},
])
def test_invalid_input_is_rejected(client, make_source, now, mutation):
    _, key = make_source()
    r = client.post(API, json={**login_event(now), **mutation}, headers=key)
    assert r.status_code == 422, r.text


def test_hostile_strings_are_stored_inertly(make_source, db, now):
    source, _ = make_source()
    result = send(db, source, [login_event(now, user="' OR 1=1 --",
                                           description="<script>x</script>\u0000\u001b[31m")])
    assert result.accepted == 1
    stored = db.query(SecurityEvent).one()
    assert stored.username == "' or 1=1 --"
    assert "\x00" not in stored.description and "\x1b" not in stored.description


def test_malformed_json_and_oversized_body(client, make_source, monkeypatch):
    from app.core.config import get_settings
    _, key = make_source()
    headers = {**key, "Content-Type": "application/json"}
    assert client.post(API, content=b"{nope", headers=headers).status_code == 422
    assert client.post(API, content=b"[" * 200_000, headers=headers).status_code in (400, 422)
    monkeypatch.setattr(get_settings(), "max_body_bytes", 100)
    assert client.post(API, content=b"x" * 101, headers=headers).status_code == 413

    def chunks():
        for _ in range(5):
            yield b"x" * 50
    assert client.post(API, content=chunks(), headers=headers).status_code == 413


def test_batch_size_limit_and_ingest_rate_limit(client, make_source, monkeypatch, now):
    from app.core.config import get_settings
    _, key = make_source()
    monkeypatch.setattr(get_settings(), "max_batch_size", 2)
    body = {"events": [login_event(now)] * 3}
    assert client.post(f"{API}/batch", json=body, headers=key).status_code == 422
    monkeypatch.setattr(get_settings(), "rate_limit_ingest_per_minute", 1)
    r = client.post(f"{API}/batch", json=body, headers=key)
    assert r.status_code == 429 and "retry-after" in r.headers


def test_source_authentication_and_authorization(client, make_source, db, now):
    source, key = make_source(allowed_categories=["firewall"])
    assert client.post(API, json=login_event(now)).status_code == 401
    assert client.post(API, json=login_event(now), headers={"X-API-Key": "sok_bad.bad"}).status_code == 401
    wrong_secret = {"X-API-Key": key["X-API-Key"][:-2] + "zz"}
    assert client.post(API, json=login_event(now), headers=wrong_secret).status_code == 401
    assert client.post(API, json=login_event(now), headers=key).status_code == 422  # category not allowed
    source.is_active = False
    db.commit()
    assert client.post(API, json=login_event(now), headers=key).status_code == 401


def test_user_token_cannot_ingest_and_source_key_cannot_read(client, auth, make_source, now):
    _, key = make_source()
    assert client.post(API, json=login_event(now), headers=auth("security_admin")).status_code == 401
    assert client.get(API, headers=key).status_code == 401


def test_raw_payload_hidden_from_read_only(client, auth, make_source, db, now):
    source, _ = make_source()
    event_id = send(db, source, [login_event(now)]).results[0].id
    assert client.get(f"{API}/{event_id}", headers=auth("read_only")).json()["raw"] is None
    assert client.get(f"{API}/{event_id}", headers=auth("soc_analyst")).json()["raw"]


def test_filtering_sorting_pagination(client, auth, make_source, db, now):
    source, _ = make_source()
    send(db, source, [login_event(now - timedelta(seconds=i), user=f"u{i}.syn", event_id=str(i))
                      for i in range(5)])
    h = auth()
    page = client.get(f"{API}?page=2&page_size=2", headers=h).json()
    assert page["total"] == 5 and [e["username"] for e in page["items"]] == ["u2.syn", "u3.syn"]
    assert client.get(f"{API}?username=U1.syn", headers=h).json()["total"] == 1
    assert client.get(f"{API}?sort=password_hash", headers=h).status_code == 422
    assert client.get(f"{API}?q=%25", headers=h).json()["total"] == 0  # wildcard is literal
    assert client.get(f"{API}/search?q=login", headers=h).status_code == 503


@pytest.mark.parametrize(("value", "expected"), [
    (None, "informational"), (0, "informational"), (3, "low"), (6, "medium"), (8, "high"), (10, "critical"),
    ("ERR", "high"), ("fatal", "critical"),
])
def test_severity_normalization(value, expected):
    assert normalize_severity(value) == expected


def test_ip_classification():
    assert [classify_ip(i) for i in ("10.1.1.1", "8.8.8.8", "127.0.0.1", "198.51.100.1")] == \
        ["private", "public", "loopback", "documentation"]


def test_queue_outage_leaves_events_pending_then_sweep_recovers(make_source, db, now, monkeypatch):
    from app.core.config import get_settings
    from app.workers import tasks
    source, _ = make_source()
    monkeypatch.setattr(get_settings(), "processing_mode", "celery")

    def down(*a, **k):
        raise ConnectionError("broker down")
    monkeypatch.setattr(tasks.process_events_task, "apply_async", down)
    result = send(db, source, [login_event(now - timedelta(minutes=5))])
    assert result.accepted == 1 and result.queued is False
    stored = db.query(SecurityEvent).one()
    assert stored.processing_status == "pending"
    stored.received_at = now - timedelta(minutes=5)
    db.commit()
    tasks.sweep()
    db.refresh(stored)
    assert stored.processing_status == "processed"


def test_processing_failure_is_recorded_and_can_be_retried(client, auth, make_source, db, now, monkeypatch):
    from app.detection.engine import DetectionEngine
    source, _ = make_source()
    original = DetectionEngine.evaluate

    def boom(self, event):
        raise RuntimeError("secret detail")
    monkeypatch.setattr(DetectionEngine, "evaluate", boom)
    send(db, source, [login_event(now)])
    stored = db.query(SecurityEvent).one()
    assert (stored.processing_status, stored.last_error, stored.attempts) == ("failed", "RuntimeError", 1)
    monkeypatch.setattr(DetectionEngine, "evaluate", original)
    r = client.post(f"{API}/reprocess", headers=auth("security_admin"))
    assert r.json()["requeued"] == 1
    db.refresh(stored)
    assert stored.processing_status == "processed"
