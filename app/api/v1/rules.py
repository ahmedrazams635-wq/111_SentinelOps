import uuid

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import PageParams, paginate, require
from app.core.errors import Conflict, Invalid, NotFound
from app.db.session import get_db
from app.detection.mitre import catalog, resolve
from app.models import DetectionRule, User
from app.schemas.admin import RuleCreate, RuleOut, RuleUpdate
from app.schemas.common import Page
from app.services import audit

router = APIRouter(prefix="/rules", tags=["rules"])
read, manage = require("rules:read"), require("rules:manage")


def _get(db: Session, rule_id: uuid.UUID) -> DetectionRule:
    rule = db.get(DetectionRule, rule_id)
    if not rule:
        raise NotFound("Rule not found")
    return rule


def _mitre(mappings) -> list[dict]:
    try:
        return resolve([m.model_dump() for m in mappings])
    except ValueError as exc:
        raise Invalid(str(exc)) from None


@router.get("/mitre-catalog")
def mitre_catalog(_: User = Depends(read)):
    return catalog()


@router.get("", response_model=Page[RuleOut])
def list_rules(params: PageParams = Depends(), enabled: bool | None = None,
               _: User = Depends(read), db: Session = Depends(get_db)):
    query = select(DetectionRule)
    if enabled is not None:
        query = query.where(DetectionRule.enabled == enabled)
    return paginate(db, query, params, {"key": DetectionRule.key, "name": DetectionRule.name}, "key",
                    DetectionRule.id)


@router.get("/{rule_id}", response_model=RuleOut)
def get_rule(rule_id: uuid.UUID, _: User = Depends(read), db: Session = Depends(get_db)):
    return _get(db, rule_id)


@router.post("", response_model=RuleOut, status_code=201)
def create_rule(body: RuleCreate, actor: User = Depends(manage), db: Session = Depends(get_db)):
    if db.scalar(select(DetectionRule.id).where(DetectionRule.key == body.key)):
        raise Conflict("A rule with that key already exists")
    data = body.model_dump(mode="json", exclude={"mitre"})
    rule = DetectionRule(**data, mitre=_mitre(body.mitre))
    db.add(rule)
    db.flush()
    audit.record(db, "rule.created", "rule", rule.id, actor, key=rule.key)
    db.commit()
    return rule


@router.patch("/{rule_id}", response_model=RuleOut)
def update_rule(rule_id: uuid.UUID, body: RuleUpdate, actor: User = Depends(manage),
                db: Session = Depends(get_db)):
    """Editing detection logic bumps the version. Rules are disabled, never deleted."""
    rule = _get(db, rule_id)
    changes = body.model_dump(mode="json", exclude_unset=True, exclude_none=True)
    before = {k: getattr(rule, k) for k in changes}
    if "mitre" in changes:
        changes["mitre"] = _mitre(body.mitre)
    for key, value in changes.items():
        setattr(rule, key, value)
    if {"definition", "severity", "mitre"} & changes.keys():
        rule.version += 1
    audit.record(db, "rule.updated", "rule", rule.id, actor, before=before, after=changes)
    db.commit()
    return rule
