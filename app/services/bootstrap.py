"""Idempotent reference data: roles and default detection rules."""
import json
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.mitre import resolve
from app.models import DetectionRule, Role
from app.schemas.admin import RuleCreate

ROLES = {"security_admin": "Full administration", "soc_analyst": "Triage and investigation",
         "incident_responder": "Investigation and incident closure", "read_only": "View only"}
RULES_PATH = Path(__file__).parents[1] / "detection" / "default_rules.json"


def seed_reference_data(db: Session) -> int:
    """Adds missing roles and rules. Never overwrites a rule an admin has edited."""
    for name, description in ROLES.items():
        if not db.get(Role, name):
            db.add(Role(name=name, description=description))
    existing = set(db.scalars(select(DetectionRule.key)))
    added = 0
    for item in json.loads(RULES_PATH.read_text(encoding="utf-8")):
        rule = RuleCreate.model_validate(item)
        if rule.key not in existing:
            db.add(DetectionRule(**rule.model_dump(mode="json", exclude={"mitre"}),
                                 mitre=resolve([m.model_dump() for m in rule.mitre])))
            added += 1
    db.commit()
    return added
