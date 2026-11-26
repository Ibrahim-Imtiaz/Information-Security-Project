from dataclasses import dataclass
from typing import Callable

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import constant_time_equals, hash_token
from app.models.entities import User, UserSession
from app.models.enums import AuditOutcome, UserRole
from app.repositories.user_repo import SessionRepository
from app.services.audit_service import AuditService


@dataclass
class AuthContext:
    user: User
    session: UserSession


def get_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def get_current_auth(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    """
    Validate the HttpOnly session cookie against server-side UserSession storage.
    Never trusts client-supplied roles or headers for identity.
    """
    settings = get_settings()
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise AuthenticationError(code="AUTH_REQUIRED", message="Authentication required.")

    token_hash = hash_token(raw_token)
    session_repo = SessionRepository(db)
    session_obj = session_repo.get_active_by_token_hash(token_hash)
    if session_obj is None:
        raise AuthenticationError(code="SESSION_INVALID", message="Session is invalid or expired.")

    user = session_obj.user
    if user is None or not user.is_active:
        raise AuthenticationError(code="ACCOUNT_DISABLED", message="Account is unavailable.")

    return AuthContext(user=user, session=session_obj)


def verify_csrf(request: Request, auth: AuthContext = Depends(get_current_auth)) -> AuthContext:
    """
    Enforce double-submit CSRF validation on authenticated state-changing requests.
    """
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        csrf_header = request.headers.get("X-CSRF-Token", "")
        if not csrf_header or not constant_time_equals(csrf_header, auth.session.csrf_token):
            raise AuthorizationError(
                code="CSRF_VALIDATION_FAILED",
                message="Invalid or missing CSRF token.",
            )
    return auth


def require_roles(*allowed_roles: UserRole, check_csrf: bool = True) -> Callable[..., AuthContext]:
    """
    Server-side RBAC dependency factory.
    Rejects unauthorized roles with a generic 403 response and logs the denial.
    """
    auth_dep = verify_csrf if check_csrf else get_current_auth

    def _dependency(
        request: Request,
        auth: AuthContext = Depends(auth_dep),
        db: Session = Depends(get_db),
    ) -> AuthContext:
        if auth.user.role not in allowed_roles:
            AuditService(db).record(
                actor=f"user:{auth.user.id}:{auth.user.username}",
                actor_role=auth.user.role.value,
                action="AUTHZ_DENIED",
                resource_type="endpoint",
                resource_id=request.url.path,
                outcome=AuditOutcome.DENIED,
                metadata={"method": request.method, "required_roles": [r.value for r in allowed_roles]},
            )
            db.commit()
            raise AuthorizationError()
        return auth

    return _dependency
