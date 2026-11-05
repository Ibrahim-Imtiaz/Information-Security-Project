import uuid
from datetime import datetime
from typing import Any, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum as SAEnum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.core.exceptions import ImmutableRecordError
from app.core.security import utc_now
from app.models.enums import (
    AlertProcessingStatus,
    AlertSeverity,
    ApprovalStatus,
    AuditOutcome,
    CaseStatus,
    ContainmentStatus,
    ExecutionStatus,
    IdempotencyStatus,
    RollbackStatus,
    StepStatus,
    UserRole,
)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(SAEnum(UserRole, native_enum=False), nullable=False, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    sessions: Mapped[list["UserSession"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    submitted_alerts: Mapped[list["Alert"]] = relationship(back_populates="submitted_by")


class UserSession(Base):
    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    user: Mapped["User"] = relationship(back_populates="sessions")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    external_event_id: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    alert_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[AlertSeverity] = mapped_column(
        SAEnum(AlertSeverity, native_enum=False), index=True, nullable=False
    )
    normalized_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    processing_status: Mapped[AlertProcessingStatus] = mapped_column(
        SAEnum(AlertProcessingStatus, native_enum=False),
        default=AlertProcessingStatus.RECEIVED,
        index=True,
        nullable=False,
    )
    submitted_by_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    metadata_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    ground_truth: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)

    submitted_by: Mapped[Optional["User"]] = relationship(back_populates="submitted_alerts")
    case: Mapped[Optional["Case"]] = relationship(back_populates="alert", uselist=False)
    decisions: Mapped[list["SecurityDecisionRecord"]] = relationship(back_populates="alert")


class Playbook(Base):
    __tablename__ = "playbooks"
    __table_args__ = (UniqueConstraint("name", "version", name="uq_playbook_name_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True, nullable=False)
    configuration: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    executions: Mapped[list["Execution"]] = relationship(back_populates="playbook")


class Case(Base):
    __tablename__ = "cases"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("alerts.id", ondelete="RESTRICT"), unique=True, index=True, nullable=False
    )
    case_status: Mapped[CaseStatus] = mapped_column(
        SAEnum(CaseStatus, native_enum=False), default=CaseStatus.OPEN, index=True, nullable=False
    )
    risk_severity: Mapped[AlertSeverity] = mapped_column(
        SAEnum(AlertSeverity, native_enum=False), index=True, nullable=False
    )
    decision: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    assigned_to_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    alert: Mapped["Alert"] = relationship(back_populates="case")
    executions: Mapped[list["Execution"]] = relationship(
        back_populates="case", order_by="Execution.started_at.desc()"
    )
    enrichments: Mapped[list["EnrichmentResult"]] = relationship(
        back_populates="case", order_by="EnrichmentResult.created_at.desc()"
    )
    timeline_events: Mapped[list["CaseTimelineEvent"]] = relationship(
        back_populates="case", order_by="CaseTimelineEvent.created_at.asc()"
    )
    decisions: Mapped[list["SecurityDecisionRecord"]] = relationship(
        back_populates="case", order_by="SecurityDecisionRecord.created_at.desc()"
    )
    containment_actions: Mapped[list["SimulatedContainmentAction"]] = relationship(
        back_populates="case", order_by="SimulatedContainmentAction.created_at.desc()"
    )


class Execution(Base):
    __tablename__ = "executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    playbook_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("playbooks.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    playbook_version: Mapped[int] = mapped_column(Integer, nullable=False)
    execution_status: Mapped[ExecutionStatus] = mapped_column(
        SAEnum(ExecutionStatus, native_enum=False),
        default=ExecutionStatus.PENDING,
        index=True,
        nullable=False,
    )
    current_step: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    retry_metadata: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    triggered_by_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    duration_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    is_benchmark_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    case: Mapped["Case"] = relationship(back_populates="executions")
    playbook: Mapped["Playbook"] = relationship(back_populates="executions")
    steps: Mapped[list["ExecutionStep"]] = relationship(
        back_populates="execution", order_by="ExecutionStep.step_order"
    )
    approval_requests: Mapped[list["ApprovalRequest"]] = relationship(back_populates="execution")
    containment_actions: Mapped[list["SimulatedContainmentAction"]] = relationship(back_populates="execution")


class ExecutionStep(Base):
    __tablename__ = "execution_steps"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("executions.id", ondelete="CASCADE"), index=True, nullable=False
    )
    step_order: Mapped[int] = mapped_column(Integer, nullable=False)
    step_name: Mapped[str] = mapped_column(String(128), nullable=False)
    step_type: Mapped[str] = mapped_column(String(64), nullable=False)
    input_summary: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    output_summary: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    status: Mapped[StepStatus] = mapped_column(
        SAEnum(StepStatus, native_enum=False), default=StepStatus.PENDING, nullable=False
    )
    explanation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    execution: Mapped["Execution"] = relationship(back_populates="steps")


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("executions.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    step_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("execution_steps.id", ondelete="SET NULL"), index=True, nullable=True
    )
    requested_action: Mapped[str] = mapped_column(String(128), nullable=False)
    target: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    action_parameters: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    requested_by_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    decided_by_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    status: Mapped[ApprovalStatus] = mapped_column(
        SAEnum(ApprovalStatus, native_enum=False), default=ApprovalStatus.PENDING, index=True, nullable=False
    )
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    decided_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    execution: Mapped["Execution"] = relationship(back_populates="approval_requests")


class EnrichmentResult(Base):
    __tablename__ = "enrichment_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    tool_name: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    result: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    case: Mapped["Case"] = relationship(back_populates="enrichments")


class CaseTimelineEvent(Base):
    __tablename__ = "case_timeline_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    execution_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("executions.id", ondelete="SET NULL"), index=True, nullable=True
    )
    event_name: Mapped[str] = mapped_column(String(96), index=True, nullable=False)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)

    case: Mapped["Case"] = relationship(back_populates="timeline_events")


class SecurityDecisionRecord(Base):
    __tablename__ = "security_decisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("alerts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    rule_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False)
    classification: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[AlertSeverity] = mapped_column(
        SAEnum(AlertSeverity, native_enum=False), index=True, nullable=False
    )
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    threshold: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    matched_indicators: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    reasoning: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    decision_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    ground_truth_label: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    is_benchmark_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)

    case: Mapped["Case"] = relationship(back_populates="decisions")
    alert: Mapped["Alert"] = relationship(back_populates="decisions")


class SimulatedContainmentAction(Base):
    __tablename__ = "containment_actions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("executions.id", ondelete="CASCADE"), index=True, nullable=False
    )
    case_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cases.id", ondelete="CASCADE"), index=True, nullable=False
    )
    step_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("execution_steps.id", ondelete="SET NULL"), index=True, nullable=True
    )
    action_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    reversible: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    original_state: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    new_state: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    rollback_state: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    status: Mapped[ContainmentStatus] = mapped_column(
        SAEnum(ContainmentStatus, native_enum=False), index=True, nullable=False
    )
    rollback_status: Mapped[RollbackStatus] = mapped_column(
        SAEnum(RollbackStatus, native_enum=False),
        default=RollbackStatus.NOT_ROLLED_BACK,
        index=True,
        nullable=False,
    )
    rolled_back_by_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    rollback_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)
    rolled_back_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    execution: Mapped["Execution"] = relationship(back_populates="containment_actions")
    case: Mapped["Case"] = relationship(back_populates="containment_actions")


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    updated_by_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )


class AuditEvent(Base):
    """
    Append-only security and compliance audit trail.
    Updates and deletes are blocked at the ORM and application levels.
    """

    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_resource", "resource_type", "resource_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    actor: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    actor_role: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    action: Mapped[str] = mapped_column(String(96), index=True, nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)
    outcome: Mapped[AuditOutcome] = mapped_column(
        SAEnum(AuditOutcome, native_enum=False), index=True, nullable=False
    )
    sanitized_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)


@event.listens_for(AuditEvent, "before_update")
def _prevent_audit_update(_mapper, _connection, _target) -> None:
    raise ImmutableRecordError("Audit events are strictly append-only and cannot be updated.")


@event.listens_for(AuditEvent, "before_delete")
def _prevent_audit_delete(_mapper, _connection, _target) -> None:
    raise ImmutableRecordError("Audit events are strictly append-only and cannot be deleted.")


class ConfigurationHistory(Base):
    __tablename__ = "configuration_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    changed_by_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    setting_name: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    previous_value: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    new_value: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)


class IdempotencyRecord(Base):
    __tablename__ = "idempotency_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    request_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    associated_result: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    processing_status: Mapped[IdempotencyStatus] = mapped_column(
        SAEnum(IdempotencyStatus, native_enum=False),
        default=IdempotencyStatus.IN_PROGRESS,
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)
