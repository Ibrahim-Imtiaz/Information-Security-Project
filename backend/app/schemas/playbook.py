from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import AlertSeverity, PlaybookFailureBehavior

ALLOWED_STEP_TYPES = (
    "analyze_alert",
    "extract_indicators",
    "check_ip_reputation",
    "check_domain_reputation",
    "check_malware_hash",
    "correlate_related_events",
    "request_human_approval",
    "simulate_ip_block",
    "simulate_account_suspension",
    "generate_investigation_summary",
)


class PlaybookStepConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=2, max_length=128)
    step_type: Literal[
        "analyze_alert",
        "extract_indicators",
        "check_ip_reputation",
        "check_domain_reputation",
        "check_malware_hash",
        "correlate_related_events",
        "request_human_approval",
        "simulate_ip_block",
        "simulate_account_suspension",
        "generate_investigation_summary",
    ]
    enabled: bool = True
    parameters: dict[str, Any] = Field(default_factory=dict)
    requires_approval: bool = False
    failure_behavior: PlaybookFailureBehavior = PlaybookFailureBehavior.ABORT
    max_retries: int = Field(default=1, ge=0, le=5)
    rollback_action: Optional[str] = Field(default=None, max_length=128)


class PlaybookConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trigger_alert_types: list[str] = Field(default_factory=list, max_length=32)
    min_severity: AlertSeverity = AlertSeverity.LOW
    max_retries: int = Field(default=2, ge=0, le=5)
    steps: list[PlaybookStepConfig] = Field(..., min_length=1, max_length=25)

    @field_validator("trigger_alert_types")
    @classmethod
    def clean_alert_types(cls, values: list[str]) -> list[str]:
        return [v.strip().lower() for v in values if v.strip()]


class PlaybookCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=3, max_length=128, pattern=r"^[a-zA-Z0-9_.-]+$")
    description: str = Field(..., min_length=5, max_length=1000)
    enabled: bool = True
    configuration: PlaybookConfig


class PlaybookUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: Optional[str] = Field(default=None, min_length=5, max_length=1000)
    enabled: Optional[bool] = None
    configuration: Optional[PlaybookConfig] = None


class PlaybookExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., min_length=36, max_length=36)


class CaseExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    playbook_id: Optional[str] = Field(default=None, min_length=36, max_length=36)


class PlaybookValidationResult(BaseModel):
    valid: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class PlaybookOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    description: str
    version: int
    enabled: bool
    configuration: dict[str, Any]
    created_at: datetime
    updated_at: datetime
