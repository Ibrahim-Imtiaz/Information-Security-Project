from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import AuditEvent
from app.models.enums import AuditOutcome


class AuditRepository:
    """
    Strictly append-only repository for AuditEvent records.
    Update and delete operations are intentionally omitted.
    """

    def __init__(self, db: Session) -> None:
        self.db = db

    def append(self, event: AuditEvent) -> AuditEvent:
        self.db.add(event)
        self.db.flush()
        return event

    def get_by_id(self, event_id: str) -> Optional[AuditEvent]:
        return self.db.scalar(select(AuditEvent).where(AuditEvent.id == event_id))

    def list_events(
        self,
        *,
        action: Optional[str] = None,
        resource_type: Optional[str] = None,
        outcome: Optional[AuditOutcome] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditEvent]:
        stmt = select(AuditEvent)
        if action:
            stmt = stmt.where(AuditEvent.action == action)
        if resource_type:
            stmt = stmt.where(AuditEvent.resource_type == resource_type)
        if outcome:
            stmt = stmt.where(AuditEvent.outcome == outcome)
        stmt = stmt.order_by(AuditEvent.timestamp.desc()).limit(limit).offset(offset)
        return list(self.db.scalars(stmt).all())
