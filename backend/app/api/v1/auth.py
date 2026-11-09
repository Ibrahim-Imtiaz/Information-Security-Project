from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, get_current_auth, verify_csrf
from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import RateLimitError
from app.core.rate_limit import rate_limiter
from app.schemas.auth import AuthSessionOut, LoginRequest, UserOut
from app.schemas.common import StatusMessage
from app.services.auth_service import AuthService

router = APIRouter()


@router.post("/login", response_model=AuthSessionOut)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthSessionOut:
    settings = get_settings()
    client_ip = get_client_ip(request)
    rate_key = f"login:{client_ip}:{payload.username.lower()}"
    allowed, retry_after = rate_limiter.check(
        rate_key,
        max_requests=settings.login_rate_limit_max,
        window_seconds=settings.login_rate_limit_window_seconds,
    )
    if not allowed:
        raise RateLimitError(retry_after=retry_after)

    service = AuthService(db)
    user, session_obj, raw_token = service.authenticate_and_create_session(
        username=payload.username,
        password=payload.password,
        ip_address=client_ip,
        user_agent=request.headers.get("User-Agent"),
    )

    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.session_ttl_minutes * 60,
        path="/",
    )

    return AuthSessionOut(
        user=UserOut.model_validate(user),
        csrf_token=session_obj.csrf_token,
        expires_at=session_obj.expires_at,
    )


@router.post("/logout", response_model=StatusMessage)
def logout(
    response: Response,
    auth: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
) -> StatusMessage:
    settings = get_settings()
    AuthService(db).logout(auth.user, auth.session)
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    return StatusMessage(message="Logged out successfully.")


@router.get("/me", response_model=AuthSessionOut)
def get_me(auth: AuthContext = Depends(get_current_auth)) -> AuthSessionOut:
    return AuthSessionOut(
        user=UserOut.model_validate(auth.user),
        csrf_token=auth.session.csrf_token,
        expires_at=auth.session.expires_at,
    )
