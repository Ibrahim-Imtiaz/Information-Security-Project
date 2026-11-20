from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import ContainmentStatus, ExecutionStatus, RollbackStatus, StepStatus


class ExecutionStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    execution_id: str
    step_order: int
    step_name: str
    step_type: str
    input_summary: Optional[dict[str, Any]]
    output_summary: Optional[dict[str, Any]]
    status: StepStatus
    explanation: Optional[str]
    started_at: Optional[datetime]
    ended_at: Optional[datetime]


class ExecutionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    case_id: str
    playbook_id: str
    playbook_version: int
    execution_status: ExecutionStatus
    current_step: Optional[str]
    retry_count: int
    max_retries: int
    retry_metadata: Optional[dict[str, Any]]
    triggered_by_id: Optional[str] = None
    duration_ms: Optional[float] = None
    is_benchmark_run: bool = False
    started_at: Optional[datetime]
    ended_at: Optional[datetime]
    steps: list[ExecutionStepOut] = []


class CaseTimelineEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    case_id: str
    execution_id: Optional[str]
    event_name: str
    actor: str
    status: str
    explanation: str
    evidence: dict[str, Any]
    correlation_id: str
    created_at: datetime


class ContainmentActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    execution_id: str
    case_id: str
    step_id: Optional[str]
    action_type: str
    target: str
    reversible: bool
    original_state: dict[str, Any]
    new_state: dict[str, Any]
    rollback_state: Optional[dict[str, Any]] = None
    status: ContainmentStatus
    rollback_status: RollbackStatus
    rolled_back_by_id: Optional[str]
    rollback_reason: Optional[str]
    created_at: datetime
    rolled_back_at: Optional[datetime]


class RollbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=3, max_length=1000)
    confirm_high_impact: bool = False
