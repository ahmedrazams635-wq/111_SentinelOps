"""Additive filters used by the Phase 2 interface."""
from datetime import timedelta

from tests.helpers import login_event


def _attack(client, key, now):
    events = [login_event(now - timedelta(seconds=60 - i), event_id=f"f-{i}") for i in range(6)]
    r = client.post("/api/v1/events/batch", json={"events": events}, headers=key)
    assert r.status_code == 202, r.text
    return [item["id"] for item in r.json()["results"]]


def test_detections_and_incidents_can_be_found_from_evidence(client, auth, make_source, now):
    _, key = make_source()
    ids = _attack(client, key, now)
    head = auth("soc_analyst")

    found = client.get("/api/v1/detections", params={"event_id": ids[0]}, headers=head).json()
    assert found["total"] >= 1
    alert_id = found["items"][0]["alert_id"]

    assert client.get("/api/v1/incidents", params={"alert_id": alert_id}, headers=head).json()["total"] == 0
    created = client.post("/api/v1/incidents", json={"title": "Linked", "alert_ids": [alert_id]}, headers=head)
    assert created.status_code == 201, created.text
    linked = client.get("/api/v1/incidents", params={"alert_id": alert_id}, headers=head).json()
    assert [i["id"] for i in linked["items"]] == [created.json()["id"]]


def test_unknown_event_matches_nothing_and_filters_need_authentication(client, auth):
    missing = "00000000-0000-0000-0000-000000000000"
    head = auth("read_only")
    assert client.get("/api/v1/detections", params={"event_id": missing}, headers=head).json()["total"] == 0
    assert client.get("/api/v1/detections", params={"event_id": missing}).status_code == 401
    assert client.get("/api/v1/incidents", params={"alert_id": "nope"}, headers=head).status_code == 422
