"""One condition, evaluated the same way in Python (trigger event) and SQL (window query)."""
from sqlalchemy import and_, false

from app.detection.definition import Condition
from app.models import SecurityEvent

_LOWERED = {"category", "action", "outcome", "severity", "username", "host", "source_type"}


def _value(c: Condition):
    if c.field not in _LOWERED or c.op == "exists":
        return c.value
    return [v.lower() for v in c.value] if isinstance(c.value, list) else c.value.lower()


def matches(event: SecurityEvent, conditions: list[Condition]) -> bool:
    for c in conditions:
        actual, expected = getattr(event, c.field), _value(c)
        if c.op == "exists":
            ok = (actual is not None) == expected
        elif actual is None:
            ok = False  # SQL semantics: NULL never satisfies a comparison
        elif c.op == "eq":
            ok = actual == expected
        elif c.op == "ne":
            ok = actual != expected
        elif c.op == "in":
            ok = actual in expected
        elif c.op == "not_in":
            ok = actual not in expected
        elif c.op == "contains":
            ok = expected in actual
        else:
            ok = actual.startswith(expected)
        if not ok:
            return False
    return True


def _clause(c: Condition):
    col, v = getattr(SecurityEvent, c.field), _value(c)
    match c.op:
        case "eq":
            return col == v
        case "ne":
            return col != v
        case "in":
            return col.in_(v)
        case "not_in":
            return col.not_in(v)
        case "contains":
            return col.contains(v, autoescape=True)
        case "startswith":
            return col.startswith(v, autoescape=True)
    return col.is_not(None) if v else col.is_(None)


def sql_filter(conditions: list[Condition]):
    return and_(*[_clause(c) for c in conditions]) if conditions else false()
