"""Structured JSON logging. Only whitelisted extra fields are emitted."""
import json
import logging
import sys
from datetime import UTC, datetime

_FIELDS = ("request_id", "method", "path", "status", "duration_ms", "user_id", "source_id",
           "event_id", "count", "error_type", "rule")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out = {"ts": datetime.now(UTC).isoformat(), "level": record.levelname,
               "logger": record.name, "message": record.getMessage()}
        out.update({f: getattr(record, f) for f in _FIELDS if hasattr(record, f)})
        if record.exc_info:
            # Type only: exception messages from database drivers can contain row data.
            out["error_type"] = record.exc_info[0].__name__
        return json.dumps(out, default=str)


def setup_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger("sentinelops")
    root.handlers, root.propagate = [handler], False
    root.setLevel(logging.INFO)
