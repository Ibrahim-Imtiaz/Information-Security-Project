from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.models.enums import UserRole
from app.repositories.playbook_repo import ConfigRepository, ContainmentRepository
from app.schemas.case_detail import ConfigurationHistoryOut
from app.schemas.execution import ContainmentActionOut, RollbackRequest
from app.schemas.playbook import PlaybookOut
from app.security_engine.rollback_manager import RollbackManager
from app.services.playbook_service import PlaybookService

router = APIRouter()


@router.get("/actions", response_model=list[ContainmentActionOut])
def list_containment_actions(
    case_id: Optional[str] = Query(default=None),
    reversible_only: bool = Query(default=False),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> list[ContainmentActionOut]:
    items = ContainmentRepository(db).list_actions(
        case_id=case_id,
        reversible_only=reversible_only,
    )
    return [ContainmentActionOut.model_validate(i) for i in items]


@router.get("/actions/{action_id}", response_model=ContainmentActionOut)
def get_containment_action(
    action_id: str,
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> ContainmentActionOut:
    item = ContainmentRepository(db).get_by_id(action_id)
    if item is None:
        raise NotFoundError(code="CONTAINMENT_NOT_FOUND", message="Containment action not found.")
    return ContainmentActionOut.model_validate(item)


@router.post("/actions/{action_id}", response_model=ContainmentActionOut)
def initiate_rollback(
    action_id: str,
    payload: RollbackRequest,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> ContainmentActionOut:
    action = RollbackManager(db).rollback_containment(
        action_id=action_id,
        actor=auth.user,
        reason=payload.reason,
        confirm_high_impact=payload.confirm_high_impact,
    )
    return ContainmentActionOut.model_validate(action)


@router.get("/config-history", response_model=list[ConfigurationHistoryOut])
def list_config_history(
    _auth: AuthContext = Depends(require_roles(UserRole.ADMIN, check_csrf=False)),
    db: Session = Depends(get_db),
) -> list[ConfigurationHistoryOut]:
    items = ConfigRepository(db).list_history(limit=50)
    return [ConfigurationHistoryOut.model_validate(i) for i in items]


@router.post("/config-history/{history_id}/restore", response_model=PlaybookOut)
def restore_playbook_config(
    history_id: str,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> PlaybookOut:
    pb = PlaybookService(db).restore_playbook_from_history(history_id, actor=auth.user)
    return PlaybookOut.model_validate(pb)
