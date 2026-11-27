from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.models.enums import ApprovalStatus, UserRole
from app.schemas.approval import ApprovalDecisionRequest, ApprovalRequestOut
from app.services.approval_service import ApprovalService

router = APIRouter()


@router.get("", response_model=list[ApprovalRequestOut])
def list_approvals(
    status: Optional[ApprovalStatus] = Query(default=None),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> list[ApprovalRequestOut]:
    return ApprovalService(db).list_approvals(status=status)


@router.get("/{approval_id}", response_model=ApprovalRequestOut)
def get_approval(
    approval_id: str,
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> ApprovalRequestOut:
    return ApprovalService(db).get_approval(approval_id)


@router.post("/{approval_id}/approve", response_model=ApprovalRequestOut)
def approve_request(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> ApprovalRequestOut:
    forced = ApprovalDecisionRequest(decision="APPROVED", reason=payload.reason)
    return ApprovalService(db).decide(approval_id=approval_id, payload=forced, actor=auth.user)


@router.post("/{approval_id}/deny", response_model=ApprovalRequestOut)
def deny_request(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> ApprovalRequestOut:
    forced = ApprovalDecisionRequest(decision="DENIED", reason=payload.reason)
    return ApprovalService(db).decide(approval_id=approval_id, payload=forced, actor=auth.user)
