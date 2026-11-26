from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.models.entities import CaseTimelineEvent
from app.models.enums import AlertProcessingStatus, AlertSeverity, AuditOutcome, CaseStatus, UserRole
from app.repositories.alert_repo import CaseRepository
from app.repositories.playbook_repo import TimelineRepository
from app.schemas.alert import CaseOut, SecurityDecisionOut
from app.schemas.case_detail import CaseDetailOut
from app.schemas.execution import CaseTimelineEventOut
from app.schemas.execution import ExecutionOut
from app.schemas.playbook import CaseExecutionRequest
from app.security_engine.alert_analyzer import AlertAnalyzer
from app.security_engine.playbook_executor import PlaybookExecutor
from app.repositories.playbook_repo import PlaybookRepository
from app.services.audit_service import AuditService
from app.utils.sanitization import correlation_id_ctx

router = APIRouter()


@router.get("", response_model=list[CaseOut])
def list_cases(
    search: Optional[str] = Query(default=None, max_length=128),
    severity: Optional[AlertSeverity] = Query(default=None),
    status: Optional[CaseStatus] = Query(default=None),
    alert_type: Optional[str] = Query(default=None, max_length=64),
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> list[CaseOut]:
    cases = CaseRepository(db).list_cases(
        limit=limit,
        offset=offset,
        search=search,
        severity=severity,
        status=status,
        alert_type=alert_type,
        date_from=date_from,
        date_to=date_to,
    )
    return [CaseOut.model_validate(c) for c in cases]


@router.get("/{case_id}", response_model=CaseDetailOut)
def get_case(
    case_id: str,
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> CaseDetailOut:
    case = CaseRepository(db).get_full_detail(case_id)
    if case is None:
        raise NotFoundError(code="CASE_NOT_FOUND", message="Case not found.")
    return CaseDetailOut.model_validate(case)


@router.get("/{case_id}/timeline", response_model=list[CaseTimelineEventOut])
def get_case_timeline(
    case_id: str,
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> list[CaseTimelineEventOut]:
    case = CaseRepository(db).get_by_id(case_id)
    if case is None:
        raise NotFoundError(code="CASE_NOT_FOUND", message="Case not found.")
    events = TimelineRepository(db).list_for_case(case_id)
    return [CaseTimelineEventOut.model_validate(e) for e in events]


@router.post("/{case_id}/execute", response_model=ExecutionOut, status_code=201)
def execute_case_playbook(
    case_id: str,
    payload: CaseExecutionRequest,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> ExecutionOut:
    case = CaseRepository(db).get_by_id(case_id)
    if case is None:
        raise NotFoundError(code="CASE_NOT_FOUND", message="Case not found.")

    executor = PlaybookExecutor(db)
    playbook = (
        PlaybookRepository(db).get_by_id(payload.playbook_id)
        if payload.playbook_id
        else executor.select_playbook_for_case(case)
    )
    if playbook is None:
        raise NotFoundError(code="PLAYBOOK_NOT_MATCHED", message="No enabled playbook matches this case.")

    execution = executor.start_execution(playbook=playbook, case=case, actor=auth.user)
    return ExecutionOut.model_validate(execution)


@router.post("/{case_id}/analyze", response_model=SecurityDecisionOut)
def analyze_case(
    case_id: str,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> SecurityDecisionOut:
    case = CaseRepository(db).get_by_id(case_id)
    if case is None or case.alert is None:
        raise NotFoundError(code="CASE_NOT_FOUND", message="Case not found.")

    analysis = AlertAnalyzer(db).analyze(alert=case.alert, case=case)
    case.alert.processing_status = AlertProcessingStatus.TRIAGED
    if case.case_status == CaseStatus.OPEN:
        case.case_status = (
            CaseStatus.FALSE_POSITIVE
            if analysis.rule_result.classification in ("FALSE_POSITIVE", "BENIGN_ARTIFACT")
            else CaseStatus.INVESTIGATING
        )

    actor_label = f"user:{auth.user.id}:{auth.user.username}"
    TimelineRepository(db).append(
        CaseTimelineEvent(
            case_id=case.id,
            event_name="ANALYSIS_COMPLETED",
            actor=actor_label,
            status=analysis.rule_result.classification,
            explanation=analysis.reasoning_text,
            evidence={
                "rule_name": analysis.rule_result.rule_name,
                "rule_version": analysis.rule_result.rule_version,
                "decision_latency_ms": analysis.decision_record.decision_latency_ms,
            },
            correlation_id=correlation_id_ctx.get() or "system",
        )
    )
    AuditService(db).record(
        actor=actor_label,
        actor_role=auth.user.role.value,
        action="CASE_ANALYZED",
        resource_type="case",
        resource_id=case.id,
        outcome=AuditOutcome.SUCCESS,
        metadata={"rule_name": analysis.rule_result.rule_name, "classification": analysis.rule_result.classification},
    )
    db.commit()
    db.refresh(analysis.decision_record)
    return SecurityDecisionOut.model_validate(analysis.decision_record)
