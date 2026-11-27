from typing import Any

from fastapi import APIRouter, Body, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.models.enums import UserRole
from app.repositories.playbook_repo import PlaybookRepository
from app.schemas.execution import ExecutionOut
from app.schemas.playbook import (
    ALLOWED_STEP_TYPES,
    PlaybookCreate,
    PlaybookExecuteRequest,
    PlaybookOut,
    PlaybookUpdate,
    PlaybookValidationResult,
)
from app.services.playbook_service import PlaybookService

router = APIRouter()


@router.get("/actions", response_model=list[dict[str, Any]])
def list_supported_actions(
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
) -> list[dict[str, Any]]:
    descriptions = {
        "analyze_alert": ("Analyze Alert", "Runs deterministic rule engine and risk scoring.", False),
        "extract_indicators": ("Extract Indicators", "Extracts IPs, domains, hashes, emails, and users.", False),
        "check_ip_reputation": ("Check IP Reputation (Mock)", "Queries seeded local IP reputation fixture.", False),
        "check_domain_reputation": ("Check Domain Reputation (Mock)", "Queries seeded local domain fixture.", False),
        "check_malware_hash": ("Check Malware Hash (Mock)", "Queries seeded local SHA-256 hash fixture.", False),
        "correlate_related_events": ("Correlate Related Events", "Searches persisted local alerts for shared IOCs.", False),
        "request_human_approval": ("Request Human Approval", "Pauses playbook execution pending authorized decision.", True),
        "simulate_ip_block": ("Simulate IP Block", "Records a reversible simulated firewall block (never touches real OS).", True),
        "simulate_account_suspension": ("Simulate Account Suspension", "Records a reversible simulated account suspension.", True),
        "generate_investigation_summary": ("Generate Investigation Summary", "Summarizes case evidence and decision.", False),
    }
    return [
        {
            "step_type": st,
            "label": descriptions[st][0],
            "description": descriptions[st][1],
            "high_impact": descriptions[st][2],
        }
        for st in ALLOWED_STEP_TYPES
    ]


@router.get("", response_model=list[PlaybookOut])
def list_playbooks(
    enabled_only: bool = Query(default=False),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> list[PlaybookOut]:
    items = PlaybookRepository(db).list_playbooks(enabled_only=enabled_only)
    return [PlaybookOut.model_validate(p) for p in items]


@router.get("/{playbook_id}", response_model=PlaybookOut)
def get_playbook(
    playbook_id: str,
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> PlaybookOut:
    pb = PlaybookRepository(db).get_by_id(playbook_id)
    if pb is None:
        raise NotFoundError(code="PLAYBOOK_NOT_FOUND", message="Playbook not found.")
    return PlaybookOut.model_validate(pb)


@router.post("", response_model=PlaybookOut, status_code=status.HTTP_201_CREATED)
def create_playbook(
    payload: PlaybookCreate,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> PlaybookOut:
    pb = PlaybookService(db).create_playbook(payload, actor=auth.user)
    return PlaybookOut.model_validate(pb)


@router.put("/{playbook_id}", response_model=PlaybookOut)
def update_playbook_version(
    playbook_id: str,
    payload: PlaybookUpdate,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> PlaybookOut:
    pb = PlaybookService(db).update_playbook_version(playbook_id, payload, actor=auth.user)
    return PlaybookOut.model_validate(pb)


@router.patch("/{playbook_id}/toggle", response_model=PlaybookOut)
def toggle_playbook(
    playbook_id: str,
    enabled: bool = Body(..., embed=True),
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> PlaybookOut:
    pb = PlaybookService(db).toggle_enabled(playbook_id, enabled=enabled, actor=auth.user)
    return PlaybookOut.model_validate(pb)


@router.post("/validate", response_model=PlaybookValidationResult)
def validate_playbook(
    config: dict[str, Any] = Body(...),
    _auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> PlaybookValidationResult:
    return PlaybookService(db).validate(config)


@router.post("/{playbook_id}/execute", response_model=ExecutionOut, status_code=status.HTTP_201_CREATED)
def execute_playbook(
    playbook_id: str,
    payload: PlaybookExecuteRequest,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> ExecutionOut:
    execution = PlaybookService(db).execute_for_case(playbook_id, payload.case_id, actor=auth.user)
    return ExecutionOut.model_validate(execution)
