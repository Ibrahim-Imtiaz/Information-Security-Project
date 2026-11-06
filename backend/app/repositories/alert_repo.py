from datetime import datetime
from typing import Optional

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload

from app.models.entities import Alert, Case, IdempotencyRecord
from app.models.enums import AlertSeverity, CaseStatus


class AlertRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, alert: Alert) -> Alert:
        self.db.add(alert)
        self.db.flush()
        return alert

    def get_by_id(self, alert_id: str) -> Optional[Alert]:
        return self.db.scalar(select(Alert).where(Alert.id == alert_id))

    def get_by_external_event_id(self, external_event_id: str) -> Optional[Alert]:
        return self.db.scalar(select(Alert).where(Alert.external_event_id == external_event_id))

    def list_alerts(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        alert_type: Optional[str] = None,
        severity: Optional[AlertSeverity] = None,
    ) -> list[Alert]:
        stmt = select(Alert)
        if alert_type:
            stmt = stmt.where(Alert.alert_type == alert_type)
        if severity:
            stmt = stmt.where(Alert.severity == severity)
        stmt = stmt.order_by(Alert.created_at.desc()).limit(limit).offset(offset)
        return list(self.db.scalars(stmt).all())

    def find_related_alerts(
        self,
        *,
        exclude_alert_id: str,
        alert_type: Optional[str] = None,
        limit: int = 25,
    ) -> list[Alert]:
        stmt = select(Alert).where(Alert.id != exclude_alert_id)
        if alert_type:
            stmt = stmt.where(Alert.alert_type == alert_type)
        stmt = stmt.order_by(Alert.created_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())


class CaseRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, case: Case) -> Case:
        self.db.add(case)
        self.db.flush()
        return case

    def get_by_id(self, case_id: str) -> Optional[Case]:
        stmt = select(Case).options(joinedload(Case.alert)).where(Case.id == case_id)
        return self.db.scalar(stmt)

    def get_full_detail(self, case_id: str) -> Optional[Case]:
        stmt = (
            select(Case)
            .options(
                joinedload(Case.alert),
                joinedload(Case.timeline_events),
                joinedload(Case.decisions),
                joinedload(Case.enrichments),
                joinedload(Case.containment_actions),
                joinedload(Case.executions),
            )
            .where(Case.id == case_id)
        )
        return self.db.execute(stmt).unique().scalar_one_or_none()

    def get_by_alert_id(self, alert_id: str) -> Optional[Case]:
        return self.db.scalar(select(Case).where(Case.alert_id == alert_id))

    def list_cases(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        search: Optional[str] = None,
        severity: Optional[AlertSeverity] = None,
        status: Optional[CaseStatus] = None,
        alert_type: Optional[str] = None,
        date_from: Optional[datetime] = None,
        date_to: Optional[datetime] = None,
    ) -> list[Case]:
        stmt = select(Case).join(Alert, Case.alert_id == Alert.id).options(joinedload(Case.alert))
        if severity:
            stmt = stmt.where(Case.risk_severity == severity)
        if status:
            stmt = stmt.where(Case.case_status == status)
        if alert_type:
            stmt = stmt.where(Alert.alert_type == alert_type)
        if date_from:
            stmt = stmt.where(Case.created_at >= date_from)
        if date_to:
            stmt = stmt.where(Case.created_at <= date_to)
        if search:
            pattern = f"%{search.strip()}%"
            stmt = stmt.where(
                or_(
                    Case.id.ilike(pattern),
                    Case.decision.ilike(pattern),
                    Case.explanation.ilike(pattern),
                    Alert.external_event_id.ilike(pattern),
                    Alert.alert_type.ilike(pattern),
                    Alert.source.ilike(pattern),
                )
            )
        stmt = stmt.order_by(Case.created_at.desc()).limit(limit).offset(offset)
        return list(self.db.scalars(stmt).all())


class IdempotencyRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_key(self, idempotency_key: str) -> Optional[IdempotencyRecord]:
        return self.db.scalar(
            select(IdempotencyRecord).where(IdempotencyRecord.idempotency_key == idempotency_key)
        )

    def create(self, record: IdempotencyRecord) -> IdempotencyRecord:
        self.db.add(record)
        self.db.flush()
        return record
