import pytest
from sqlalchemy import select

from app.models import Detection
from tests.helpers import failures, login_event, send


def test_single_event_rule_fires_without_optional_group_fields(db, make_source, now):
    source, _ = make_source()
    event = {"category": "cloud", "action": "logging_disabled", "timestamp": now.isoformat()}
    send(db, source, [event, {**event, "event_id": "second"}])
    assert len(db.scalars(select(Detection)).all()) == 2  # unrelated unknowns are not merged


@pytest.mark.parametrize("body", [
    b'{"category":"system","action":"x","event_id":"\\ud800"}',
    b'{"category":"system","action":"x","user":"a\\u0000b"}',
    b'{"category":"system","action":"x","metadata":{"\\ud800":"\\udfff"}}',
])
def test_hostile_unicode_in_events_never_500s(client, make_source, body):
    _, key = make_source()
    r = client.post("/api/v1/events", content=body, headers={**key, "Content-Type": "application/json"})
    assert r.status_code in (202, 422), r.text


def test_hostile_unicode_elsewhere_never_500s(client, auth):
    h = {**auth("soc_analyst"), "Content-Type": "application/json"}
    assert client.get("/api/v1/events?username=%00", headers=h).status_code == 422
    for body in (b'{"email":"a\\u0000@example.com","password":"x"}', b'{"email":"\\ud800","password":"\\ud800"}'):
        r = client.post("/api/v1/auth/login", content=body, headers={"Content-Type": "application/json"})
        assert r.status_code in (401, 422), r.text


def test_alerts_sort_by_severity_rank(client, auth, make_source, db, now):
    source, _ = make_source()
    send(db, source, [*failures(now, 5), login_event(now, outcome="success")])
    items = client.get("/api/v1/alerts?sort=-severity", headers=auth()).json()["items"]
    assert [a["severity"] for a in items] == ["high", "medium"]
