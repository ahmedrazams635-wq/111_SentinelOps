"""Parse RFC 5424 and RFC 3164 syslog lines into the structured event shape.

A JSON object in the message body is treated as structured event fields. Otherwise
common OpenSSH messages are recognised; anything else becomes a generic system event.
"""
import json
import re
from datetime import UTC, datetime

_SEVERITY = ["critical", "critical", "critical", "high", "medium", "low", "informational", "informational"]
_PRI = re.compile(r"^<(\d{1,3})>(.*)$", re.S)
_V5424 = re.compile(r"^1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[(?:\\.|[^\]\\])*\])+) ?(.*)$", re.S)
_V3164 = re.compile(r"^([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^:\[\s]+)(?:\[\d+\])?: ?(.*)$", re.S)
_SSH = re.compile(r"^(Failed|Accepted) (password|publickey) for (invalid user )?(\S+) from ([0-9a-fA-F:.]+) port \d+")
ALLOWED = {"category", "action", "outcome", "severity", "user", "src_ip", "dst_ip", "dst_port",
           "resource", "process", "privileged", "event_id", "description", "metadata"}


class SyslogError(ValueError):
    pass


def parse(line: str, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    m = _PRI.match(line.strip())
    if not m or int(m.group(1)) > 191:
        raise SyslogError("Missing or invalid syslog priority")
    pri, rest = int(m.group(1)), m.group(2)
    host = process = timestamp = None
    if v5 := _V5424.match(rest):
        timestamp, host, process, message = v5.group(1), v5.group(2), v5.group(3), v5.group(7).lstrip("\ufeff")
    elif v3 := _V3164.match(rest):
        stamp, host, process, message = v3.groups()
        # RFC 3164 has no year or zone: assume UTC and the most recent such date.
        try:
            parsed = datetime.strptime(f"{now.year} {stamp}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
            if (parsed - now).days >= 1:
                parsed = parsed.replace(year=now.year - 1)
            timestamp = parsed.isoformat()
        except ValueError:
            raise SyslogError("Invalid syslog timestamp") from None
    else:
        raise SyslogError("Unrecognised syslog format")

    event: dict = {"category": "system", "action": "syslog_message", "severity": _SEVERITY[pri % 8],
                   "description": message[:2000], "metadata": {"facility": pri // 8, "raw_line": line[:4096]}}
    if timestamp and timestamp != "-":
        event["timestamp"] = timestamp
    if host and host != "-":
        event["host"] = host
    if process and process != "-":
        event["process"] = process

    if message.startswith("{"):
        try:
            body = json.loads(message)
        except (json.JSONDecodeError, RecursionError):
            raise SyslogError("Invalid JSON in syslog message") from None
        event.update({k: v for k, v in body.items() if k in ALLOWED - {"metadata"}})
        event["metadata"]["body"] = body
    elif ssh := _SSH.match(message):
        result, method, _, user, ip = ssh.groups()
        event.update(category="authentication", action="ssh_login", user=user, src_ip=ip,
                     outcome="success" if result == "Accepted" else "failure",
                     privileged=user == "root")
        event["metadata"]["method"] = method
    return event
