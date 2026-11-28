from typing import Any

from fastapi import APIRouter, Depends

from app.api.deps import AuthContext, require_roles
from app.fixtures.samples import SECURITY_FIXTURES
from app.models.enums import UserRole

router = APIRouter()


@router.get("", response_model=list[dict[str, Any]])
def list_fixtures(
    _auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR, check_csrf=False)),
) -> list[dict[str, Any]]:
    return SECURITY_FIXTURES
