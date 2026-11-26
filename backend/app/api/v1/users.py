from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.models.enums import UserRole
from app.repositories.user_repo import UserRepository
from app.schemas.auth import UserCreate, UserOut, UserUpdate
from app.services.auth_service import AuthService

router = APIRouter()


@router.get("", response_model=list[UserOut])
def list_users(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(require_roles(UserRole.ADMIN, check_csrf=False)),
    db: Session = Depends(get_db),
) -> list[UserOut]:
    users = UserRepository(db).list_users(limit=limit, offset=offset)
    return [UserOut.model_validate(u) for u in users]


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> UserOut:
    user = AuthService(db).create_user(payload, actor=auth.user)
    return UserOut.model_validate(user)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: str,
    payload: UserUpdate,
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> UserOut:
    user = AuthService(db).update_user(user_id, payload, actor=auth.user)
    return UserOut.model_validate(user)
