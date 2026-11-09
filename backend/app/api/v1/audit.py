from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.models.enums import AuditOutcome, UserRole
from app.repositories.audit_repo import AuditRepository
from app.schemas.audit import AuditEventOut

router = APIRouter()


@router.get("", response_model=list[AuditEventOut])
def list_audit_events(
    action: Optional[str] = Query(default=None, max_length=96),
    resource_type: Optional[str] = Query(default=None, max_length=64),
    outcome: Optional[AuditOutcome] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(require_roles(UserRole.ADMIN, check_csrf=False)),
    db: Session = Depends(get_db),
) -> list[AuditEventOut]:
    events = AuditRepository(db).list_events(
        action=action,
        resource_type=resource_type,
        outcome=outcome,
        limit=limit,
        offset=offset,
    )
    return [AuditEventOut.model_validate(e) for e in events]
