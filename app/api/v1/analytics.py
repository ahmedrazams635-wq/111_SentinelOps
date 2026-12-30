from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require
from app.core.errors import Invalid
from app.db.session import get_db
from app.schemas.analytics import CountItem, NamedCount, SeriesItem, TechniqueCount
from app.services import analytics as q

router = APIRouter(prefix="/analytics", tags=["analytics"], dependencies=[Depends(require("analytics:read"))])


def period(start: datetime | None = None, end: datetime | None = None) -> tuple[datetime, datetime]:
    """Defaults to the last 7 days; at most 366 days."""
    end = end or datetime.now(UTC) + timedelta(minutes=5)
    start = start or end - timedelta(days=7)
    start, end = (t if t.tzinfo else t.replace(tzinfo=UTC) for t in (start, end))
    if start > end or end - start > timedelta(days=366):
        raise Invalid("Invalid date range (maximum 366 days)")
    return start, end


@router.get("/events-by-category", response_model=list[CountItem])
def events_by_category(p=Depends(period), db: Session = Depends(get_db)):
    return q.events_by_category(db, *p)


@router.get("/alerts-by-severity", response_model=list[CountItem])
def alerts_by_severity(p=Depends(period), db: Session = Depends(get_db)):
    return q.alerts_by_severity(db, *p)


@router.get("/incident-status", response_model=list[CountItem])
def incident_status(p=Depends(period), db: Session = Depends(get_db)):
    return q.incident_status(db, *p)


@router.get("/activity", response_model=list[SeriesItem])
def activity(interval: Literal["hour", "day"] = "hour", p=Depends(period), db: Session = Depends(get_db)):
    return q.activity(db, *p, interval)


@router.get("/detection-trends", response_model=list[SeriesItem])
def detection_trends(interval: Literal["hour", "day"] = "day", p=Depends(period), db: Session = Depends(get_db)):
    return q.detection_trends(db, *p, interval)


@router.get("/top-sources", response_model=list[NamedCount])
def top_sources(limit: int = Query(10, ge=1, le=50), p=Depends(period), db: Session = Depends(get_db)):
    return q.top_sources(db, *p, limit)


@router.get("/top-rules", response_model=list[NamedCount])
def top_rules(limit: int = Query(10, ge=1, le=50), p=Depends(period), db: Session = Depends(get_db)):
    return q.top_rules(db, *p, limit)


@router.get("/mitre-techniques", response_model=list[TechniqueCount])
def mitre_techniques(p=Depends(period), db: Session = Depends(get_db)):
    return q.mitre_distribution(db, *p)
