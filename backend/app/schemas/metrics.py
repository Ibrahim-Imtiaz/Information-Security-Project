from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class ClassificationMetricsBlock(BaseModel):
    sample_count: int = 0
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0
    detection_coverage: Optional[float] = None
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    undefined_reasons: list[str] = Field(default_factory=list)


class ExecutionMetricsBlock(BaseModel):
    total_executions: int = 0
    active_executions: int = 0
    completed_executions: int = 0
    waiting_approval_executions: int = 0
    failed_executions: int = 0
    rolled_back_executions: int = 0
    total_steps: int = 0
    failed_steps: int = 0
    successful_execution_rate: Optional[float] = None
    failed_step_rate: Optional[float] = None
    average_playbook_execution_ms: Optional[float] = None
    average_decision_latency_ms: Optional[float] = None
    total_approvals: int = 0
    denied_approvals: int = 0
    approval_denial_rate: Optional[float] = None
    total_reversible_actions: int = 0
    rolled_back_actions: int = 0
    rollback_success_rate: Optional[float] = None
    undefined_reasons: list[str] = Field(default_factory=list)


class HistoricalMetricPoint(BaseModel):
    bucket: str
    alerts: int
    executions: int
    completed: int
    failed: int
    avg_decision_latency_ms: Optional[float] = None


class PerformanceMetricsOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_alerts: int = 0
    total_cases: int = 0
    open_cases: int = 0
    pending_approval_cases: int = 0
    contained_cases: int = 0
    false_positive_cases: int = 0
    critical_high_alerts: int = 0
    live_execution_metrics: ExecutionMetricsBlock
    live_classification_metrics: ClassificationMetricsBlock
    fixture_benchmark_metrics: ClassificationMetricsBlock
    fixture_execution_metrics: ExecutionMetricsBlock
    historical_series: list[HistoricalMetricPoint] = Field(default_factory=list)
    calculated_at: datetime


class ExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    export_type: Literal["CASE", "AUDIT", "METRICS"]
    format: Literal["JSON", "CSV"] = "JSON"
    case_id: Optional[str] = Field(default=None, min_length=36, max_length=36)
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None


class ExportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    export_id: str
    export_type: str
    format: str
    record_count: int
    generated_at: datetime
    filename: str = Field(..., max_length=128)
