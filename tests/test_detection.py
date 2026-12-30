from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from app.detection.definition import Definition
from app.detection.mitre import catalog, resolve
from app.models import Alert, Detection, DetectionRule, SecurityEvent
from tests.helpers import failures, login_event, send


def found(db, key):
    return db.scalars(select(Detection).join(DetectionRule).where(DetectionRule.key == key)
                      .execution_options(populate_existing=True)).all()


@pytest.fixture
def source(make_source):
    return make_source()[0]


def test_threshold_fires_at_five_not_four(db, source, now):
    send(db, source, failures(now, 4))
    assert found(db, "auth-repeated-failures") == []
    send(db, source, [login_event(now - timedelta(seconds=10))])
    (detection,) = found(db, "auth-repeated-failures")
    assert detection.event_count == 5 and len(detection.events) == 5
    assert "not a confirmed incident" in detection.explanation
    assert detection.mitre[0]["technique_id"] == "T1110.001"


def test_events_outside_window_do_not_correlate(db, source, now):
    send(db, source, [login_event(now - timedelta(seconds=400 * i)) for i in range(1, 8)])
    assert found(db, "auth-repeated-failures") == []


def test_groups_are_independent(db, source, now):
    send(db, source, failures(now, 3, ip="203.0.113.1") + failures(now, 3, ip="203.0.113.2"))
    assert found(db, "auth-repeated-failures") == []


def test_late_arriving_event_still_correlates(db, source, now):
    events = failures(now, 5, step=10)
    send(db, source, [events[0], *events[2:]])
    send(db, source, [events[1]])
    assert len(found(db, "auth-repeated-failures")) == 1


def test_further_events_extend_one_detection_and_alert(db, source, now):
    send(db, source, failures(now, 5, start_ago=200))
    send(db, source, failures(now, 5, start_ago=100))
    (detection,) = found(db, "auth-repeated-failures")
    assert detection.event_count == 10
    assert len(db.scalars(select(Alert)).all()) == 1


def test_separate_burst_correlates_into_the_open_alert(db, source, now):
    send(db, source, failures(now, 5, start_ago=7200))
    send(db, source, failures(now, 5, start_ago=100))
    assert len(found(db, "auth-repeated-failures")) == 2
    (alert,) = db.scalars(select(Alert).execution_options(populate_existing=True)).all()
    assert alert.occurrence_count == 2


def test_closed_alert_evidence_is_not_reused(db, source, now):
    send(db, source, failures(now, 5, start_ago=200))
    alert = db.scalars(select(Alert)).one()
    alert.status = "false_positive"
    db.commit()
    send(db, source, [login_event(now - timedelta(seconds=20))])
    assert len(found(db, "auth-repeated-failures")) == 1
    send(db, source, failures(now, 4, start_ago=15, step=2))
    assert len(found(db, "auth-repeated-failures")) == 2
    assert len(db.scalars(select(Alert)).all()) == 2


def test_password_spray_counts_distinct_accounts(db, source, now):
    send(db, source, [login_event(now - timedelta(seconds=60 - i), user="same.syn") for i in range(5)])
    assert found(db, "auth-multi-account-targeting") == []
    send(db, source, [login_event(now - timedelta(seconds=30 - i), user=f"u{i}.syn") for i in range(4)])
    (detection,) = found(db, "auth-multi-account-targeting")
    assert "5 accounts" in detection.explanation


def test_sequence_success_after_failures(db, source, now):
    send(db, source, failures(now, 5))
    assert found(db, "auth-success-after-failures") == []
    send(db, source, [login_event(now, outcome="success")])
    (detection,) = found(db, "auth-success-after-failures")
    assert detection.event_count == 6 and detection.severity == "high"


def test_sequence_needs_correct_order(db, source, now):
    send(db, source, [login_event(now - timedelta(seconds=300), outcome="success"), *failures(now, 5)])
    assert found(db, "auth-success-after-failures") == []


def test_sequence_when_success_is_processed_first(db, source, now):
    send(db, source, [login_event(now, outcome="success")])
    send(db, source, failures(now, 5))
    assert len(found(db, "auth-success-after-failures")) == 1


def test_privileged_account_raises_severity(db, source, now):
    send(db, source, failures(now, 5, privileged=True))
    assert found(db, "auth-repeated-failures")[0].severity == "high"


def test_disabled_rule_does_not_fire(db, source, now):
    rule = db.scalar(select(DetectionRule).where(DetectionRule.key == "auth-repeated-failures"))
    rule.enabled = False
    db.commit()
    send(db, source, failures(now, 8))
    assert found(db, "auth-repeated-failures") == []


def test_admin_change_and_no_false_positive_on_normal_traffic(db, source, now):
    send(db, source, [login_event(now - timedelta(minutes=i), outcome="success") for i in range(30)])
    assert db.scalars(select(Detection)).all() == []
    send(db, source, [{"category": "cloud", "action": "logging_disabled", "resource": "trail-1",
                       "timestamp": now.isoformat()}])
    assert found(db, "defense-cloud-logging-disabled")[0].mitre[0]["technique_id"] == "T1685.002"


def test_reprocessing_is_idempotent(db, source, now):
    from app.services.processing import process_events
    send(db, source, failures(now, 5))
    events = db.scalars(select(SecurityEvent)).all()
    for e in events:
        e.processing_status = "pending"
    db.commit()
    process_events(db, [e.id for e in events])
    (detection,) = found(db, "auth-repeated-failures")
    assert detection.event_count == 5 and len(db.scalars(select(Alert)).all()) == 1


def test_synthetic_dataset_exercises_every_rule(db, now):
    from app.cli import seed_synthetic
    seed_synthetic(db, 42)
    fired = set(db.scalars(select(DetectionRule.key).join(Detection)))
    expected = set(db.scalars(select(DetectionRule.key)))
    expected -= {"priv-off-hours-signin"}  # tests treat every weekday hour as business hours
    assert expected <= fired, expected - fired
    assert all(e.is_synthetic for e in db.scalars(select(SecurityEvent)))
    before = len(db.scalars(select(SecurityEvent.id)).all())
    assert before > 300


def test_off_hours_and_many_address_rules(db, source, now, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "business_hours_start_utc", 23)
    monkeypatch.setattr(get_settings(), "business_hours_end_utc", 23)
    send(db, source, [login_event(now - timedelta(minutes=i), ip=f"198.51.100.{i}", outcome="success",
                                  privileged=True) for i in range(1, 4)])
    assert found(db, "priv-off-hours-signin") and found(db, "auth-many-source-addresses")


@pytest.mark.parametrize("patch", [
    {"conditions": [{"field": "password_hash", "op": "eq", "value": "x"}]},
    {"conditions": [{"field": "action", "op": "regex", "value": ".*"}]},
    {"conditions": [{"field": "privileged", "op": "eq", "value": "yes"}]},
    {"type": "distinct"}, {"group_by": []}, {"window_seconds": 0}, {"threshold": 0},
])
def test_rule_definitions_are_strict(patch):
    base = {"type": "threshold", "conditions": [{"field": "action", "op": "eq", "value": "login"}],
            "group_by": ["username"], "explanation": "x"}
    Definition.model_validate(base)
    with pytest.raises(ValidationError):
        Definition.model_validate({**base, **patch})


def test_mitre_catalog_is_consistent(db):
    with pytest.raises(ValueError):
        resolve([{"technique_id": "T9999", "rationale": "invented"}])
    for rule in db.scalars(select(DetectionRule)):
        for m in rule.mitre:
            assert m["technique_id"] in catalog()["techniques"] and m["rationale"]


def test_concurrent_workers_create_one_detection(db, source, now):
    from concurrent.futures import ThreadPoolExecutor

    from app.db.session import session_factory
    from app.models import EventSource

    def worker(i):
        with session_factory()() as session:
            own = session.get(EventSource, source.id)
            send(session, own, [login_event(now - timedelta(seconds=60 - i), event_id=f"c{i}")])

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(worker, range(24)))
    (detection,) = found(db, "auth-repeated-failures")
    assert detection.event_count == 24
    assert len(db.scalars(select(Alert)).all()) == 1
