"""Make untrusted payloads safe to store: bounded, no NULs, secrets redacted."""
import math
import re

from app.core.errors import Invalid

MAX_DEPTH, MAX_KEYS, MAX_STRING, MAX_ITEMS = 6, 100, 4096, 200
REDACTED = "[REDACTED]"
_SECRET_KEY = re.compile(
    r"(pass(word|wd)?|secret|token|authorization|cookie|api[_-]?key|private[_-]?key|credential)", re.I)
_SECRET_TEXT = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization)"
    r"(\s*[=:]\s*)(\"[^\"]*\"|bearer\s+\S+|\S+)")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value: str, limit: int = MAX_STRING) -> str:
    value = _CONTROL.sub("", value.encode("utf-8", "replace").decode("utf-8"))
    return _SECRET_TEXT.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", value[:limit])


def sanitize(value, depth: int = 0):
    if depth > MAX_DEPTH:
        raise Invalid("Payload is nested too deeply")
    if isinstance(value, dict):
        if len(value) > MAX_KEYS:
            raise Invalid("Payload has too many keys")
        out = {}
        for key, item in value.items():
            k = clean_text(str(key), 128)
            out[k] = REDACTED if _SECRET_KEY.search(k) else sanitize(item, depth + 1)
        return out
    if isinstance(value, list):
        if len(value) > MAX_ITEMS:
            raise Invalid("Payload list is too long")
        return [sanitize(v, depth + 1) for v in value]
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, float) and not math.isfinite(value):
        raise Invalid("Payload contains a non-finite number")
    if isinstance(value, int) and abs(value) > 2**63:
        raise Invalid("Payload contains an oversized integer")
    return value
