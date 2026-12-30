"""Turn a validated EventIn into the standard schema."""
import ipaddress
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import ContextEntry, EventSource
from app.schemas.events import EventIn
from app.services.sanitize import clean_text

SEVERITIES = ["informational", "low", "medium", "high", "critical"]
_SEVERITY_ALIASES = {
    "debug": "informational", "info": "informational", "informational": "informational",
    "notice": "low", "low": "low", "warn": "medium", "warning": "medium", "medium": "medium",
    "moderate": "medium", "err": "high", "error": "high", "high": "high",
    "crit": "critical", "critical": "critical", "alert": "critical", "emerg": "critical", "fatal": "critical",
}
_CATEGORY_ALIASES = {
    "auth": "authentication", "authentication": "authentication", "login": "authentication",
    "authorization": "authorization", "authz": "authorization", "access": "authorization",
    "endpoint": "endpoint", "edr": "endpoint", "network": "network", "net": "network",
    "firewall": "firewall", "fw": "firewall", "application": "application", "app": "application",
    "cloud": "cloud", "system": "system", "os": "system", "admin": "admin", "administrative": "admin",
}
_OUTCOMES = {
    "success": "success", "successful": "success", "succeeded": "success", "ok": "success",
    "allow": "success", "allowed": "success", "accept": "success", "accepted": "success",
    "failure": "failure", "fail": "failure", "failed": "failure", "deny": "failure",
    "denied": "failure", "block": "failure", "blocked": "failure", "drop": "failure", "dropped": "failure",
}


class NormalizationError(ValueError):
    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.errors = [{"field": field, "type": "normalization", "message": message}]


def normalize_timestamp(value, now: datetime) -> tuple[datetime, bool, bool]:
    """Returns (UTC time, inferred-from-receipt, assumed-UTC)."""
    if value is None:
        return now, True, False
    assumed = False
    try:
        if isinstance(value, (int, float)):
            ts = datetime.fromtimestamp(value / 1000 if value > 1e11 else value, UTC)
        else:
            ts = datetime.fromisoformat(value.strip())
            if ts.tzinfo is None:
                ts, assumed = ts.replace(tzinfo=UTC), True
            ts = ts.astimezone(UTC)
    except (ValueError, OverflowError, OSError):
        raise NormalizationError("timestamp", "Use ISO 8601 or a Unix epoch number") from None
    s = get_settings()
    if ts > now + timedelta(seconds=s.max_future_skew_seconds):
        raise NormalizationError("timestamp", "Timestamp is in the future")
    if ts < now - timedelta(days=s.max_event_age_days):
        raise NormalizationError("timestamp", "Timestamp is older than the accepted age")
    return ts, False, assumed


def normalize_severity(value) -> str:
    """Strings use common aliases; integers use a 0-10 (CEF-like) scale."""
    if value is None:
        return "informational"
    if isinstance(value, int):
        if not 0 <= value <= 10:
            raise NormalizationError("severity", "Numeric severity must be 0-10")
        return SEVERITIES[0 if value == 0 else 1 if value <= 3 else 2 if value <= 6 else 3 if value <= 8 else 4]
    result = _SEVERITY_ALIASES.get(value.strip().lower())
    if result is None:
        raise NormalizationError("severity", "Unknown severity")
    return result


def normalize_category(value: str) -> str:
    result = _CATEGORY_ALIASES.get(value.strip().lower())
    if result is None:
        raise NormalizationError("category", "Unknown event category")
    return result


def classify_ip(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return "loopback"
    for doc in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"):
        if addr in ipaddress.ip_network(doc):
            return "documentation"
    return "private" if addr.is_private else "public"


class Enricher:
    """Loads operator-supplied context once per ingestion request."""

    def __init__(self, db: Session):
        entries = db.scalars(select(ContextEntry)).all()
        self.identities = {e.key.lower(): e.attributes for e in entries if e.kind == "identity"}
        self.hosts = {e.key.lower(): e.attributes for e in entries if e.kind == "host"}
        self.networks = [(ipaddress.ip_network(e.key), e.attributes) for e in entries if e.kind == "network"]

    def enrich(self, user: str | None, host: str | None, ips: dict[str, str | None]) -> dict:
        out: dict = {}
        if user and user in self.identities:
            out["identity"] = self.identities[user]
        if host and host in self.hosts:
            out["host"] = self.hosts[host]
        for label, ip in ips.items():
            if not ip:
                continue
            info = {"scope": classify_ip(ip)}
            addr = ipaddress.ip_address(ip)
            matches = [(n, a) for n, a in self.networks if addr in n]
            if matches:
                info["network"] = max(matches, key=lambda m: m[0].prefixlen)[1]
            out[label] = info
        return out


def is_off_hours(ts: datetime) -> bool:
    s = get_settings()
    return ts.weekday() >= 5 or not s.business_hours_start_utc <= ts.hour < s.business_hours_end_utc


def normalize(event: EventIn, source: EventSource, enricher: Enricher, now: datetime) -> dict:
    """Returns column values for SecurityEvent (without raw/fingerprint)."""
    category = normalize_category(event.category)
    if source.allowed_categories and category not in source.allowed_categories:
        raise NormalizationError("category", "This source may not submit this category")
    ts, inferred, assumed = normalize_timestamp(event.timestamp, now)
    action = "_".join(event.action.lower().replace("-", "_").split())
    outcome = _OUTCOMES.get((event.outcome or "").strip().lower(), "unknown")

    def text(value, limit, lower=False):
        if not value:
            return None
        value = clean_text(value, limit)
        return (value.lower() if lower else value) or None

    user = text(event.user, 255, True)
    host = text(event.host, 255, True)
    src = str(event.src_ip) if event.src_ip else None
    dst = str(event.dst_ip) if event.dst_ip else None
    enrichment = enricher.enrich(user, host, {"src_ip": src, "dst_ip": dst})
    fields = {
        "category": category, "action": action, "outcome": outcome, "username": user,
        "src_ip": src, "dst_ip": dst, "dst_port": event.dst_port, "host": host,
        "resource": text(event.resource, 512), "process": text(event.process, 255),
        "privileged": event.privileged or bool(enrichment.get("identity", {}).get("privileged")),
    }
    description = text(event.description, 2000) or \
        f"{category} {action} ({outcome}) user={user or '-'} src={src or '-'}"
    return {
        **fields, "severity": normalize_severity(event.severity), "description": description,
        "event_time": ts, "time_inferred": inferred, "off_hours": is_off_hours(ts),
        "normalized": {**fields, "timezone_assumed_utc": assumed}, "enrichment": enrichment,
    }
