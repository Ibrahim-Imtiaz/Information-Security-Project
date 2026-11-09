from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.models.enums import AuditOutcome, UserRole
from app.repositories.playbook_repo import ConfigRepository
from app.schemas.case_detail import SecurityPolicySettingsOut, SecurityPolicySettingsUpdate
from app.services.audit_service import AuditService

router = APIRouter()

_SELF_APPROVAL_KEY = "allow_self_approval"


@router.get("/security-policy", response_model=SecurityPolicySettingsOut)
def get_security_policy(
    _auth: AuthContext = Depends(require_roles(UserRole.ADMIN, check_csrf=False)),
    db: Session = Depends(get_db),
) -> SecurityPolicySettingsOut:
    setting = ConfigRepository(db).get_setting(_SELF_APPROVAL_KEY)
    enabled = bool(setting.value.get("enabled", False)) if setting and isinstance(setting.value, dict) else False
    return SecurityPolicySettingsOut(allow_self_approval=enabled)


@router.put("/security-policy", response_model=SecurityPolicySettingsOut)
def update_security_policy(
    payload: SecurityPolicySettingsUpdate,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> SecurityPolicySettingsOut:
    repo = ConfigRepository(db)
    setting = repo.set_setting(
        _SELF_APPROVAL_KEY,
        {"enabled": payload.allow_self_approval},
        changed_by_id=auth.user.id,
    )
    AuditService(db).record(
        actor=f"user:{auth.user.id}:{auth.user.username}",
        actor_role=auth.user.role.value,
        action="SECURITY_POLICY_UPDATED",
        resource_type="security_policy",
        resource_id=_SELF_APPROVAL_KEY,
        outcome=AuditOutcome.SUCCESS,
        metadata={"allow_self_approval": bool(setting.value["enabled"])},
    )
    db.commit()
    return SecurityPolicySettingsOut(allow_self_approval=bool(setting.value["enabled"]))
