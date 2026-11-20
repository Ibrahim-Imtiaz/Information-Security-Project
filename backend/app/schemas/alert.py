from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import AlertProcessingStatus, AlertSeverity, CaseStatus


class AlertIndicators(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_ip: Optional[str] = Field(default=None, max_length=64)
    destination_ip: Optional[str] = Field(default=None, max_length=64)
    username: Optional[str] = Field(default=None, max_length=128)
    hostname: Optional[str] = Field(default=None, max_length=255)
    sender_email: Optional[str] = Field(default=None, max_length=255)
    url: Optional[str] = Field(default=None, max_length=1024)
    file_hash: Optional[str] = Field(default=None, max_length=128)
    failed_attempts: Optional[int] = Field(default=None, ge=0, le=1_000_000)


class AlertSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    external_event_id: str = Field(
        ...,
        min_length=3,
        max_length=128,
        pattern=r"^[a-zA-Z0-9_.:-]+$",
        description="Unique caller-supplied event/idempotency identifier.",
    )
    source: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    alert_type: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    severity: AlertSeverity
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=3, max_length=2000)
    observed_at: Optional[datetime] = None
    indicators: AlertIndicators = Field(default_factory=AlertIndicators)
    raw_tags: list[str] = Field(default_factory=list, max_length=20)
    metadata: dict[str, Any] = Field(default_factory=dict)
    auto_execute: bool = False
    ground_truth: Optional[str] = Field(default=None, pattern=r"^(malicious|benign)$")

    @field_validator("raw_tags")
    @classmethod
    def validate_tags(cls, tags: list[str]) -> list[str]:
        cleaned: list[str] = []
        for t in tags:
            tag = t.strip()
            if not tag or len(tag) > 48:
                raise ValueError("Each tag must be between 1 and 48 characters.")
            cleaned.append(tag)
        return cleaned

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, meta: dict[str, Any]) -> dict[str, Any]:
        if len(meta) > 25:
            raise ValueError("Metadata cannot contain more than 25 keys.")
        return meta


class NormalizedAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    external_event_id: str
    source: str
    alert_type: str
    severity: AlertSeverity
    title: str
    description: str
    observed_at: datetime
    indicators: dict[str, Any]
    tags: list[str]
    metadata: dict[str, Any] = Field(default_factory=dict)
    schema_version: str = "1.0"


class SecurityDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_id: str
    alert_id: str
    decision: str
    severity: AlertSeverity
    rule_name: str
    rule_version: str
    thresholds: dict[str, Any] = Field(default_factory=dict)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    explanation: str
    recommended_action: str
    timestamp: datetime


class SecurityDecisionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    case_id: str
    alert_id: str
    rule_name: str
    rule_version: str
    classification: str
    severity: AlertSeverity
    confidence_score: float
    threshold: dict[str, Any]
    matched_indicators: dict[str, Any]
    evidence: list[dict[str, Any]]
    reasoning: str
    recommended_action: str
    decision_latency_ms: float
    ground_truth_label: Optional[str]
    is_benchmark_run: bool
    created_at: datetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    external_event_id: str
    source: str
    alert_type: str
    severity: AlertSeverity
    normalized_payload: dict[str, Any]
    processing_status: AlertProcessingStatus
    submitted_by_id: Optional[str]
    metadata_json: Optional[dict[str, Any]] = None
    ground_truth: Optional[str] = None
    created_at: datetime


class CaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    alert_id: str
    case_status: CaseStatus
    risk_severity: AlertSeverity
    decision: Optional[str]
    explanation: Optional[str]
    assigned_to_id: Optional[str]
    created_at: datetime
    updated_at: datetime
    alert: Optional[AlertOut] = None


class AlertSubmitResponse(BaseModel):
    alert: AlertOut
    case: CaseOut
    idempotent_replay: bool = False
    validation_status: str = "ACCEPTED"
    rejection_reason: Optional[str] = None
    execution_id: Optional[str] = None
    message: str
