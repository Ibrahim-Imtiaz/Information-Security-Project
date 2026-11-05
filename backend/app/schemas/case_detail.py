from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict

from app.schemas.alert import CaseOut, SecurityDecisionOut
from app.schemas.enrichment import EnrichmentResultOut
from app.schemas.execution import (
    CaseTimelineEventOut,
    ContainmentActionOut,
    ExecutionOut,
)


class CaseDetailOut(CaseOut):
    executions: list[ExecutionOut] = []
    timeline_events: list[CaseTimelineEventOut] = []
    decisions: list[SecurityDecisionOut] = []
    enrichments: list[EnrichmentResultOut] = []
    containment_actions: list[ContainmentActionOut] = []


class ConfigurationHistoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    changed_by_id: str
    setting_name: str
    previous_value: Optional[dict[str, Any]]
    new_value: dict[str, Any]
    created_at: datetime


class SecurityPolicySettingsOut(BaseModel):
    allow_self_approval: bool = False


class SecurityPolicySettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow_self_approval: bool
