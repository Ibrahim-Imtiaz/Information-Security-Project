from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.models.entities import (
    AppSetting,
    ApprovalRequest,
    CaseTimelineEvent,
    ConfigurationHistory,
    EnrichmentResult,
    Execution,
    ExecutionStep,
    Playbook,
    SecurityDecisionRecord,
    SimulatedContainmentAction,
)
from app.models.enums import ApprovalStatus, ExecutionStatus


class PlaybookRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, playbook: Playbook) -> Playbook:
        self.db.add(playbook)
        self.db.flush()
        return playbook

    def get_by_id(self, playbook_id: str) -> Optional[Playbook]:
        return self.db.scalar(select(Playbook).where(Playbook.id == playbook_id))

    def get_latest_by_name(self, name: str) -> Optional[Playbook]:
        stmt = select(Playbook).where(Playbook.name == name).order_by(Playbook.version.desc()).limit(1)
        return self.db.scalar(stmt)

    def get_max_version(self, name: str) -> int:
        stmt = select(func.max(Playbook.version)).where(Playbook.name == name)
        return self.db.scalar(stmt) or 0

    def list_playbooks(self, *, enabled_only: bool = False) -> list[Playbook]:
        stmt = select(Playbook)
        if enabled_only:
            stmt = stmt.where(Playbook.enabled.is_(True))
        stmt = stmt.order_by(Playbook.name.asc(), Playbook.version.desc())
        return list(self.db.scalars(stmt).all())


class ExecutionRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, execution: Execution) -> Execution:
        self.db.add(execution)
        self.db.flush()
        return execution

    def create_step(self, step: ExecutionStep) -> ExecutionStep:
        self.db.add(step)
        self.db.flush()
        return step

    def get_by_id(self, execution_id: str) -> Optional[Execution]:
        stmt = (
            select(Execution)
            .options(joinedload(Execution.steps), joinedload(Execution.approval_requests))
            .where(Execution.id == execution_id)
        )
        return self.db.execute(stmt).unique().scalar_one_or_none()

    def list_executions(
        self,
        *,
        case_id: Optional[str] = None,
        status: Optional[ExecutionStatus] = None,
        limit: int = 100,
    ) -> list[Execution]:
        stmt = select(Execution).options(joinedload(Execution.steps))
        if case_id:
            stmt = stmt.where(Execution.case_id == case_id)
        if status:
            stmt = stmt.where(Execution.execution_status == status)
        stmt = stmt.order_by(Execution.started_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).unique().all())


class ApprovalRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, approval: ApprovalRequest) -> ApprovalRequest:
        self.db.add(approval)
        self.db.flush()
        return approval

    def get_by_id(self, approval_id: str) -> Optional[ApprovalRequest]:
        return self.db.scalar(select(ApprovalRequest).where(ApprovalRequest.id == approval_id))

    def list_requests(
        self,
        *,
        status: Optional[ApprovalStatus] = None,
        limit: int = 100,
    ) -> list[ApprovalRequest]:
        stmt = select(ApprovalRequest)
        if status:
            stmt = stmt.where(ApprovalRequest.status == status)
        stmt = stmt.order_by(ApprovalRequest.created_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())


class EnrichmentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, record: EnrichmentResult) -> EnrichmentResult:
        self.db.add(record)
        self.db.flush()
        return record

    def list_for_case(self, case_id: str) -> list[EnrichmentResult]:
        stmt = (
            select(EnrichmentResult)
            .where(EnrichmentResult.case_id == case_id)
            .order_by(EnrichmentResult.created_at.desc())
        )
        return list(self.db.scalars(stmt).all())


class TimelineRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def append(self, event: CaseTimelineEvent) -> CaseTimelineEvent:
        self.db.add(event)
        self.db.flush()
        return event

    def list_for_case(self, case_id: str) -> list[CaseTimelineEvent]:
        stmt = (
            select(CaseTimelineEvent)
            .where(CaseTimelineEvent.case_id == case_id)
            .order_by(CaseTimelineEvent.created_at.asc())
        )
        return list(self.db.scalars(stmt).all())


class DecisionRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, decision: SecurityDecisionRecord) -> SecurityDecisionRecord:
        self.db.add(decision)
        self.db.flush()
        return decision

    def list_for_case(self, case_id: str) -> list[SecurityDecisionRecord]:
        stmt = (
            select(SecurityDecisionRecord)
            .where(SecurityDecisionRecord.case_id == case_id)
            .order_by(SecurityDecisionRecord.created_at.desc())
        )
        return list(self.db.scalars(stmt).all())

    def list_recent(self, limit: int = 20) -> list[SecurityDecisionRecord]:
        stmt = select(SecurityDecisionRecord).order_by(SecurityDecisionRecord.created_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())


class ContainmentRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, action: SimulatedContainmentAction) -> SimulatedContainmentAction:
        self.db.add(action)
        self.db.flush()
        return action

    def get_by_id(self, action_id: str) -> Optional[SimulatedContainmentAction]:
        return self.db.scalar(
            select(SimulatedContainmentAction).where(SimulatedContainmentAction.id == action_id)
        )

    def list_actions(
        self,
        *,
        case_id: Optional[str] = None,
        reversible_only: bool = False,
        limit: int = 100,
    ) -> list[SimulatedContainmentAction]:
        stmt = select(SimulatedContainmentAction)
        if case_id:
            stmt = stmt.where(SimulatedContainmentAction.case_id == case_id)
        if reversible_only:
            stmt = stmt.where(SimulatedContainmentAction.reversible.is_(True))
        stmt = stmt.order_by(SimulatedContainmentAction.created_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())


class ConfigRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get_setting(self, key: str) -> Optional[AppSetting]:
        return self.db.scalar(select(AppSetting).where(AppSetting.key == key))

    def set_setting(self, key: str, value: dict, changed_by_id: str) -> AppSetting:
        existing = self.get_setting(key)
        prev_val = existing.value if existing else None
        if existing is None:
            existing = AppSetting(key=key, value=value, updated_by_id=changed_by_id)
            self.db.add(existing)
        else:
            existing.value = value
            existing.updated_by_id = changed_by_id
        self.db.add(
            ConfigurationHistory(
                changed_by_id=changed_by_id,
                setting_name=key,
                previous_value=prev_val,
                new_value=value,
            )
        )
        self.db.flush()
        return existing

    def record_history(
        self,
        *,
        changed_by_id: str,
        setting_name: str,
        previous_value: Optional[dict],
        new_value: dict,
    ) -> ConfigurationHistory:
        entry = ConfigurationHistory(
            changed_by_id=changed_by_id,
            setting_name=setting_name,
            previous_value=previous_value,
            new_value=new_value,
        )
        self.db.add(entry)
        self.db.flush()
        return entry

    def get_history_by_id(self, history_id: str) -> Optional[ConfigurationHistory]:
        return self.db.scalar(select(ConfigurationHistory).where(ConfigurationHistory.id == history_id))

    def list_history(self, limit: int = 50) -> list[ConfigurationHistory]:
        stmt = select(ConfigurationHistory).order_by(ConfigurationHistory.created_at.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())
