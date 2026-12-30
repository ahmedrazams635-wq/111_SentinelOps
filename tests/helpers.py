from datetime import timedelta

from app.services.ingestion import ingest


def login_event(when, user="alice.syn", ip="203.0.113.5", outcome="failure", **extra):
    return {"timestamp": when.isoformat(), "category": "authentication", "action": "login",
            "outcome": outcome, "user": user, "src_ip": ip, **extra}


def failures(now, count, start_ago=120, step=5, **kwargs):
    return [login_event(now - timedelta(seconds=start_ago - i * step), **kwargs) for i in range(count)]


def send(db, source, events):
    return ingest(db, source, events)
