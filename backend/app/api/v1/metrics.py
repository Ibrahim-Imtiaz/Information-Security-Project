from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.core.security import utc_now
from app.fixtures.samples import SECURITY_FIXTURES
from app.models.enums import AuditOutcome, UserRole
from app.schemas.alert import AlertSubmitRequest
from app.schemas.metrics import (
    ClassificationMetricsBlock,
    ExecutionMetricsBlock,
    HistoricalMetricPoint,
    PerformanceMetricsOut,
)
from app.security_engine.metrics_calculator import MetricsCalculator
from app.services.alert_service import AlertService
from app.services.audit_service import AuditService

router = APIRouter()

_FIXTURE_GROUND_TRUTH = {
    "phishing-safe-01": "malicious",
    "brute-force-01": "malicious",
    "malware-hash-01": "malicious",
    "false-positive-01": "benign",
    "approval-denial-01": "malicious",
    "retry-idempotency-01": "malicious",
}


@router.get("/summary", response_model=PerformanceMetricsOut)
def get_metrics_summary(
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    alert_type: Optional[str] = Query(default=None, max_length=64),
    playbook_id: Optional[str] = Query(default=None, max_length=36),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> PerformanceMetricsOut:
    return MetricsCalculator(db).compute(
        date_from=date_from,
        date_to=date_to,
        alert_type=alert_type,
        playbook_id=playbook_id,
    )


@router.get("/classification", response_model=dict[str, ClassificationMetricsBlock])
def get_classification_metrics(
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    alert_type: Optional[str] = Query(default=None, max_length=64),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> dict[str, ClassificationMetricsBlock]:
    summary = MetricsCalculator(db).compute(date_from=date_from, date_to=date_to, alert_type=alert_type)
    return {
        "live": summary.live_classification_metrics,
        "fixture_benchmark": summary.fixture_benchmark_metrics,
    }


@router.get("/executions", response_model=dict[str, ExecutionMetricsBlock])
def get_execution_metrics(
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    playbook_id: Optional[str] = Query(default=None, max_length=36),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> dict[str, ExecutionMetricsBlock]:
    summary = MetricsCalculator(db).compute(date_from=date_from, date_to=date_to, playbook_id=playbook_id)
    return {
        "live": summary.live_execution_metrics,
        "fixture_benchmark": summary.fixture_execution_metrics,
    }


@router.get("/history", response_model=list[HistoricalMetricPoint])
def get_historical_metrics(
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> list[HistoricalMetricPoint]:
    return MetricsCalculator(db).compute(date_from=date_from, date_to=date_to).historical_series


@router.post("/evaluate-fixtures", response_model=PerformanceMetricsOut)
def run_fixture_benchmark(
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> PerformanceMetricsOut:
    """
    Runs a labeled controlled test-fixture evaluation batch (`is_benchmark_run=True`)
    so Precision, Recall, F1, and detection coverage can be calculated from real persisted runs.
    """
    batch_stamp = utc_now().strftime("%Y%m%d%H%M%S%f")
    svc = AlertService(db)
    for fx in SECURITY_FIXTURES:
        fx_id = fx["fixture_id"]
        if fx_id not in _FIXTURE_GROUND_TRUTH:
            continue
        payload_dict = dict(fx["payload"])
        payload_dict["external_event_id"] = f"bench-{fx_id}-{batch_stamp}"
        payload_dict["auto_execute"] = True
        payload_dict["ground_truth"] = _FIXTURE_GROUND_TRUTH[fx_id]
        req = AlertSubmitRequest.model_validate(payload_dict)
        svc.submit_alert(payload=req, actor=auth.user, is_benchmark_run=True)

    AuditService(db).record(
        actor=f"user:{auth.user.id}:{auth.user.username}",
        actor_role=auth.user.role.value,
        action="FIXTURE_BENCHMARK_EXECUTED",
        resource_type="metrics",
        resource_id=batch_stamp,
        outcome=AuditOutcome.SUCCESS,
        metadata={"batch_stamp": batch_stamp},
    )
    db.commit()
    return MetricsCalculator(db).compute()
