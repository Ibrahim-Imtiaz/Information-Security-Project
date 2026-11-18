from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import AuditOutcome


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    actor: str
    actor_role: Optional[str]
    action: str
    resource_type: str
    resource_id: Optional[str]
    timestamp: datetime
    outcome: AuditOutcome
    sanitized_metadata: dict[str, Any]
    correlation_id: str


class AuditFilterParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Optional[str] = Field(default=None, max_length=96)
    resource_type: Optional[str] = Field(default=None, max_length=64)
    outcome: Optional[AuditOutcome] = None
    limit: int = Field(default=50, ge=1, le=200)
    offset: int = Field(default=0, ge=0)
