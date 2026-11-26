from typing import Optional

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, get_client_ip, require_roles
from app.core.config import get_settings
from app.core.database import get_db
from app.core.exceptions import NotFoundError, RateLimitError
from app.core.rate_limit import rate_limiter
from app.models.enums import AlertSeverity, UserRole
from app.repositories.alert_repo import AlertRepository
from app.schemas.alert import AlertOut, AlertSubmitRequest, AlertSubmitResponse
from app.services.alert_service import AlertService

router = APIRouter()


@router.post("", response_model=AlertSubmitResponse, status_code=status.HTTP_201_CREATED)
def submit_alert(
    payload: AlertSubmitRequest,
    request: Request,
    response: Response,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key", max_length=128),
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR)),
    db: Session = Depends(get_db),
) -> AlertSubmitResponse:
    settings = get_settings()
    rate_key = f"alert:{auth.user.id}:{get_client_ip(request)}"
    allowed, retry_after = rate_limiter.check(
        rate_key,
        max_requests=settings.alert_rate_limit_max,
        window_seconds=settings.alert_rate_limit_window_seconds,
    )
    if not allowed:
        raise RateLimitError(retry_after=retry_after)

    result = AlertService(db).submit_alert(
        payload=payload,
        actor=auth.user,
        idempotency_header=idempotency_key,
    )
    if result.idempotent_replay:
        response.status_code = status.HTTP_200_OK
    return result


@router.get("", response_model=list[AlertOut])
def list_alerts(
    alert_type: Optional[str] = Query(default=None, max_length=64),
    severity: Optional[AlertSeverity] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> list[AlertOut]:
    alerts = AlertRepository(db).list_alerts(
        limit=limit,
        offset=offset,
        alert_type=alert_type,
        severity=severity,
    )
    return [AlertOut.model_validate(a) for a in alerts]


@router.get("/{alert_id}", response_model=AlertOut)
def get_alert(
    alert_id: str,
    _auth: AuthContext = Depends(
        require_roles(UserRole.ADMIN, UserRole.OPERATOR, UserRole.VIEWER, check_csrf=False)
    ),
    db: Session = Depends(get_db),
) -> AlertOut:
    alert = AlertRepository(db).get_by_id(alert_id)
    if alert is None:
        raise NotFoundError(code="ALERT_NOT_FOUND", message="Alert not found.")
    return AlertOut.model_validate(alert)
