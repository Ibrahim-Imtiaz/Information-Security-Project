from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class EnrichmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(..., min_length=36, max_length=36)
    tool_name: Literal[
        "ip_reputation",
        "domain_reputation",
        "malware_hash",
        "related_event_correlation",
    ]
    indicator_value: str = Field(..., min_length=1, max_length=512)


class EnrichmentResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    case_id: str
    tool_name: str
    result: dict[str, Any]
    evidence: dict[str, Any]
    created_at: datetime
