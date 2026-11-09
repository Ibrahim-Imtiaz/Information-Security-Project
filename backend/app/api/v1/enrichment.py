from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.core.exceptions import NotFoundError
from app.models.enums import UserRole
from app.repositories.alert_repo import CaseRepository
from app.repositories.playbook_repo import EnrichmentRepository
from app.schemas.enrichment import EnrichmentRequest, EnrichmentResultOut
from app.services.enrichment_service import EnrichmentService

router = APIRouter()


@router.post("/lookup", response_model=EnrichmentResultOut, status_code=status.HTTP_201_CREATED)
def run_enrichment_lookup(
    payload: EnrichmentRequest,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> EnrichmentResultOut:
    record = EnrichmentService(db).run_lookup(payload, actor=auth.user)
    return EnrichmentResultOut.model_validate(record)


@router.get("/case/{case_id}", response_model=list[EnrichmentResultOut])
def list_case_enrichments(
    case_id: str,
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> list[EnrichmentResultOut]:
    if CaseRepository(db).get_by_id(case_id) is None:
        raise NotFoundError(code="CASE_NOT_FOUND", message="Case not found.")
    items = EnrichmentRepository(db).list_for_case(case_id)
    return [EnrichmentResultOut.model_validate(i) for i in items]
