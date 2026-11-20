from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import ApprovalStatus


class ApprovalRequestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    execution_id: str = Field(..., min_length=36, max_length=36)
    requested_action: str = Field(..., min_length=3, max_length=128)
    reason: str = Field(..., min_length=5, max_length=1000)


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["APPROVED", "DENIED"]
    reason: str = Field(..., min_length=3, max_length=1000)


class ApprovalRequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    execution_id: str
    step_id: Optional[str] = None
    requested_action: str
    target: Optional[str] = None
    action_parameters: Optional[dict[str, Any]] = None
    requested_by_id: str
    decided_by_id: Optional[str]
    status: ApprovalStatus
    reason: Optional[str]
    created_at: datetime
    decided_at: Optional[datetime]
    case_id: Optional[str] = None
    requested_by_username: Optional[str] = None
    decided_by_username: Optional[str] = None
