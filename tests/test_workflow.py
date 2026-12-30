"""Alerts, incidents, rules, analytics and MITRE filtering through the API."""
import uuid

import pytest

from tests.helpers import failures, login_event, send

API = "/api/v1"


@pytest.fixture
def alert(client, auth, make_source, db, now):
    source, _ = make_source()
    send(db, source, [*failures(now, 6), login_event(now, outcome="success")])
    headers = auth("soc_analyst")
    items = client.get(f"{API}/alerts?q=Successful", headers=headers).json()["items"]
    assert len(items) == 1
    return items[0], headers


def test_alert_detail_events_related(client, alert):
    item, h = alert
    detail = client.get(f"{API}/alerts/{item['id']}", headers=h).json()
    assert detail["status"] == "new" and detail["detections"] and detail["history"][0]["action"] == "created"
    assert client.get(f"{API}/alerts/{item['id']}/events", headers=h).json()["total"] == 7
    assert client.get(f"{API}/alerts/{item['id']}/related", headers=h).json()
    detection = detail["detections"][0]["id"]
    assert len(client.get(f"{API}/detections/{detection}", headers=h).json()["events"]) == 7


def test_status_transitions(client, alert):
    item, h = alert
    url = f"{API}/alerts/{item['id']}/status"
    assert client.patch(url, headers=h, json={"status": "acknowledged"}).status_code == 200
    assert client.patch(url, headers=h, json={"status": "new"}).status_code == 409
    assert client.patch(url, headers=h, json={"status": "resolved"}).status_code == 422
    assert client.patch(url, headers=h, json={"status": "resolved", "reason": "tested"}).status_code == 200
    assert client.patch(url, headers=h, json={"status": "acknowledged"}).status_code == 409
    assert client.patch(url, headers=h, json={"status": "investigating"}).status_code == 200
    assert client.patch(url, headers=h, json={"status": "bogus"}).status_code == 422


def test_stale_version_is_rejected(client, alert):
    item, h = alert
    url = f"{API}/alerts/{item['id']}/status"
    client.patch(url, headers=h, json={"status": "acknowledged", "version": item["version"]})
    r = client.patch(url, headers=h, json={"status": "investigating", "version": item["version"]})
    assert r.status_code == 409


def test_assignment_and_notes(client, alert, make_user, auth):
    item, h = alert
    url = f"{API}/alerts/{item['id']}"
    analyst, viewer = make_user("soc_analyst"), make_user("read_only")
    assert client.patch(f"{url}/assignee", headers=h, json={"assignee_id": str(viewer.id)}).status_code == 422
    r = client.patch(f"{url}/assignee", headers=h, json={"assignee_id": str(analyst.id)})
    assert r.json()["assignee_id"] == str(analyst.id)
    assert client.post(f"{url}/notes", headers=h, json={"body": "checking"}).status_code == 201
    assert client.post(f"{url}/notes", headers=h, json={"body": "   "}).status_code == 422
    assert client.post(f"{url}/notes", headers=auth("read_only"), json={"body": "x"}).status_code == 403
    actions = [e["action"] for e in client.get(url, headers=h).json()["history"]]
    assert actions[-2:] == ["assigned", "note_added"]


def test_incident_lifecycle(client, alert, auth):
    item, analyst = alert
    body = {"title": "Possible account takeover", "alert_ids": [item["id"]]}
    created = client.post(f"{API}/incidents", headers=analyst, json=body)
    assert created.status_code == 201, created.text
    incident = created.json()
    assert incident["severity"] == item["severity"] and incident["classification"] == "suspected"
    assert incident["alerts"][0]["status"] == "investigating"
    url = f"{API}/incidents/{incident['id']}"

    confirm = {"classification": "confirmed", "reason": "Owner denies the sign-in"}
    assert client.patch(url, headers=analyst, json=confirm).status_code == 403
    responder = auth("incident_responder")
    assert client.patch(url, headers=responder, json={"classification": "confirmed"}).status_code == 422
    assert client.patch(url, headers=responder, json=confirm).status_code == 200
    assert client.patch(url, headers=responder, json={"status": "contained"}).status_code == 409
    for status in ("investigating", "contained"):
        assert client.patch(url, headers=analyst, json={"status": status}).status_code == 200
    assert client.patch(url, headers=responder, json={"status": "resolved", "reason": "reset"}).status_code == 200
    closed = client.patch(url, headers=responder, json={"status": "closed", "reason": "done"}).json()
    assert closed["closed_at"]
    assert client.patch(url, headers=analyst, json={"status": "investigating"}).status_code == 403

    assert client.post(f"{url}/notes", headers=analyst, json={"body": "note"}).status_code == 201
    kinds = {i["kind"] for i in client.get(f"{url}/timeline", headers=analyst).json()}
    assert kinds == {"activity", "note", "alert", "event"}
    actions = {h["action"] for h in client.get(f"{url}/history", headers=analyst).json()}
    assert {"created", "alert_added", "classification_changed", "status_changed"} <= actions
    assert client.get(f"{url}/events", headers=analyst).json()["total"] == 7


def test_incident_needs_real_non_false_positive_alerts(client, alert):
    item, h = alert
    missing = {"title": "abc", "alert_ids": [str(uuid.uuid4())]}
    assert client.post(f"{API}/incidents", headers=h, json=missing).status_code == 404
    client.patch(f"{API}/alerts/{item['id']}/status", headers=h,
                 json={"status": "false_positive", "reason": "lab"})
    r = client.post(f"{API}/incidents", headers=h, json={"title": "abc", "alert_ids": [item["id"]]})
    assert r.status_code == 422
    assert client.get(f"{API}/incidents", headers=h).json()["total"] == 0


def test_analytics_reflect_stored_data(client, alert):
    item, h = alert
    client.post(f"{API}/incidents", headers=h, json={"title": "abc", "alert_ids": [item["id"]]})
    get = lambda path: client.get(f"{API}/analytics/{path}", headers=h).json()  # noqa: E731
    assert get("events-by-category") == [{"key": "authentication", "count": 7}]
    assert sum(r["count"] for r in get("alerts-by-severity")) == \
        client.get(f"{API}/alerts", headers=h).json()["total"]
    assert get("incident-status") == [{"key": "open", "count": 1}]
    assert sum(r["count"] for r in get("activity?interval=day")) == 7
    assert sum(r["count"] for r in get("detection-trends")) == \
        client.get(f"{API}/detections", headers=h).json()["total"]
    assert get("top-sources")[0]["count"] == 7
    assert get("top-rules")
    assert "T1110.001" in {r["technique_id"] for r in get("mitre-techniques")}
    assert get("events-by-category?start=2000-01-01T00:00:00Z&end=2000-02-01T00:00:00Z") == []
    assert client.get(f"{API}/analytics/activity?interval=minute", headers=h).status_code == 422
    assert client.get(f"{API}/analytics/top-rules?start=2000-01-01T00:00:00Z", headers=h).status_code == 422


def test_mitre_filters(client, alert):
    _, h = alert
    total = lambda q: client.get(f"{API}/detections?{q}", headers=h).json()["total"]  # noqa: E731
    assert total("technique=T1110.001") == 1
    assert total("tactic=TA0006") >= 2
    assert total("tactic=TA0040") == 0
    assert client.get(f"{API}/alerts?technique=T1110.001", headers=h).json()["total"] == 1
    assert client.get(f"{API}/detections?technique=x", headers=h).status_code == 422


def test_rule_management(client, auth, make_source, db, now):
    admin = auth("security_admin")
    rule = {"key": "custom-rule", "name": "Custom", "description": "d", "severity": "low",
            "definition": {"type": "match", "conditions": [{"field": "action", "op": "eq", "value": "custom"}],
                           "explanation": "${count.__class__} $count"},
            "mitre": []}
    created = client.post(f"{API}/rules", headers=admin, json=rule)
    assert created.status_code == 201, created.text
    assert client.post(f"{API}/rules", headers=admin, json=rule).status_code == 409
    bad = {**rule, "key": "other", "mitre": [{"technique_id": "T9999", "rationale": "made up technique"}]}
    assert client.post(f"{API}/rules", headers=admin, json=bad).status_code == 422
    url = f"{API}/rules/{created.json()['id']}"
    source, _ = make_source()
    event = {"category": "system", "action": "custom", "timestamp": now.isoformat()}
    send(db, source, [event])
    detections = client.get(f"{API}/detections?rule_id={created.json()['id']}", headers=admin).json()
    assert detections["total"] == 1 and detections["items"][0]["explanation"].startswith("${count.__class__} 1")
    assert client.patch(url, headers=admin, json={"severity": "high"}).json()["version"] == 2
    assert client.patch(url, headers=admin, json={"enabled": False}).json()["version"] == 2


def test_source_key_rotation_and_context_enrichment(client, auth, now):
    admin = auth("security_admin")
    source = client.post(f"{API}/sources", headers=admin, json={"name": "idp-1", "source_type": "authentication"})
    assert source.status_code == 201
    old = source.json()["api_key"]
    assert "api_key" not in client.get(f"{API}/sources", headers=admin).json()["items"][0]
    new = client.post(f"{API}/sources/{source.json()['id']}/rotate-key", headers=admin).json()["api_key"]
    assert client.post(f"{API}/events", headers={"X-API-Key": old}, json=login_event(now)).status_code == 401
    client.put(f"{API}/sources/context", headers=admin, json={
        "kind": "identity", "key": "Alice.syn", "attributes": {"privileged": True}})
    r = client.post(f"{API}/events", headers={"X-API-Key": new}, json=login_event(now))
    event = client.get(f"{API}/events/{r.json()['results'][0]['id']}", headers=admin).json()
    assert event["privileged"] and event["enrichment"]["identity"]["privileged"]
