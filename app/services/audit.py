from sqlalchemy.orm import Session

from app.models import AuditLog, User


def record(db: Session, action: str, target_type: str, target_id=None, actor: User | None = None,
           actor_label: str | None = None, ip: str | None = None, **details) -> None:
    """Added to the caller's transaction, so the change and its audit row commit together."""
    db.add(AuditLog(actor_id=actor.id if actor else None,
                    actor_label=(actor.email if actor else actor_label or "system")[:254],
                    action=action, target_type=target_type,
                    target_id=str(target_id) if target_id else None, details=details, ip=ip))
