"""Deterministic SYNTHETIC security events. No real people, hosts or credentials.

Addresses come from private and RFC 5737 documentation ranges; accounts end in `.syn`.
"""
import random
from datetime import UTC, datetime, timedelta

USERS = [f"{n}.syn" for n in ("amber", "bilal", "chen", "devi", "emre", "farah", "goran", "hana")]
ADMIN = "root-ops.syn"
HOSTS = [f"syn-ws-{i:02d}" for i in range(1, 7)] + ["syn-db-01", "syn-web-01"]
CONTEXT = [
    ("identity", ADMIN, {"privileged": True, "department": "platform"}),
    ("identity", "amber.syn", {"privileged": False, "department": "finance"}),
    ("host", "syn-db-01", {"criticality": "high"}),
    ("network", "10.20.0.0/16", {"zone": "corporate"}),
    ("network", "203.0.113.0/24", {"zone": "untrusted-simulated"}),
]
SOURCES = {"synthetic-identity": "authentication", "synthetic-endpoint": "endpoint",
           "synthetic-firewall": "firewall", "synthetic-cloud": "cloud"}


def generate(seed: int = 42, now: datetime | None = None, normal: int = 300) -> dict[str, list[dict]]:
    """Returns {source name: [events]}. Same seed and `now` give the same output."""
    rng = random.Random(seed)
    now = (now or datetime.now(UTC)).replace(microsecond=0)
    out: dict[str, list[dict]] = {name: [] for name in SOURCES}
    counter = 0

    def add(source, when, category, action, outcome="success", severity="info", **extra):
        nonlocal counter
        counter += 1
        out[f"synthetic-{source}"].append({
            "event_id": f"syn-{seed}-{int(now.timestamp())}-{counter}", "timestamp": when.isoformat(),
            "category": category, "action": action, "outcome": outcome, "severity": severity,
            "metadata": {"synthetic": True, "scenario": extra.pop("scenario", "baseline")}, **extra})

    def ago(minutes, seconds=0):
        return now - timedelta(minutes=minutes) + timedelta(seconds=seconds)

    # Normal activity over the last 24 hours; each user keeps one address.
    for _ in range(normal):
        i = rng.randrange(len(USERS))
        user, ip, host = USERS[i], f"10.20.1.{10 + i}", HOSTS[i % 6]
        when = ago(rng.randrange(60, 1440), rng.randrange(60))
        kind = rng.choice(["auth", "auth", "endpoint", "firewall", "cloud"])
        if kind == "auth":
            ok = rng.random() > 0.04
            add("identity", when, "authentication", "login", "success" if ok else "failure",
                user=user, src_ip=ip, host=host)
        elif kind == "endpoint":
            add("endpoint", when, "endpoint", "process_start", user=user, host=host,
                process=rng.choice(["outlook.exe", "chrome.exe", "code.exe"]))
        elif kind == "firewall":
            add("firewall", when, "firewall", "connection", src_ip=ip,
                dst_ip="198.51.100.10", dst_port=rng.choice([443, 443, 80]))
        else:
            add("cloud", when, "cloud", "object_read", user=user, src_ip=ip,
                resource=f"synthetic-bucket/report-{rng.randrange(40)}.csv")

    attacker = "203.0.113.66"
    for i in range(7):  # failed sequence then success
        add("identity", ago(50, i * 20), "authentication", "login", "failure", "medium",
            user="chen.syn", src_ip=attacker, host="syn-web-01", scenario="failed-then-success")
    add("identity", ago(50, 200), "authentication", "login", "success", user="chen.syn",
        src_ip=attacker, host="syn-web-01", scenario="failed-then-success")
    for i, user in enumerate(USERS[:6]):  # one source, many accounts
        add("identity", ago(40, i * 15), "authentication", "login", "failure", "medium",
            user=user, src_ip="203.0.113.99", scenario="multi-account")
    add("identity", ago(30), "admin", "user_created", severity="low", user=ADMIN,
        resource="svc-backup.syn", scenario="admin-operations")
    add("identity", ago(29), "admin", "role_granted", severity="high", user=ADMIN, privileged=True,
        resource="svc-backup.syn:administrators", scenario="admin-operations")
    for port in range(20, 33):  # denied across many ports
        add("firewall", ago(25, port - 20), "firewall", "connection", "denied", "low",
            src_ip=attacker, dst_ip="10.20.5.5", dst_port=port, scenario="port-sweep")
    for i in range(12):  # policy violations
        add("cloud", ago(22, i * 10), "authorization", "access_resource", "denied", "low",
            user="devi.syn", resource=f"synthetic-hr/record-{i}", scenario="policy-violations")
    add("endpoint", ago(20), "endpoint", "security_tool_disabled", severity="high", user=ADMIN,
        host="syn-db-01", scenario="defense-change")
    add("endpoint", ago(19), "system", "event_log_cleared", severity="high", user=ADMIN,
        host="syn-db-01", scenario="defense-change")
    add("cloud", ago(18), "cloud", "logging_disabled", severity="high", user=ADMIN,
        resource="synthetic-audit-trail", scenario="defense-change")
    add("cloud", ago(17), "cloud", "firewall_rule_opened", severity="high", user=ADMIN,
        resource="synthetic-sg-web", scenario="defense-change")
    for i in range(25):  # bulk reads
        add("cloud", ago(12, i * 5), "cloud", "object_read", user="emre.syn", src_ip="10.20.1.14",
            resource=f"synthetic-bucket/export-{i}.csv", scenario="bulk-read")
    for i in range(3):  # one account, several source addresses
        add("identity", ago(10 - i), "authentication", "login", user="farah.syn",
            src_ip=f"198.51.100.{20 + i}", scenario="many-addresses")
    night = (now - timedelta(days=1)).replace(hour=2, minute=15)  # always outside business hours (UTC)
    add("identity", night, "authentication", "login", user=ADMIN, src_ip="10.20.1.50",
        privileged=True, scenario="off-hours-admin")
    for events in out.values():
        events.sort(key=lambda e: e["timestamp"])
    return out
