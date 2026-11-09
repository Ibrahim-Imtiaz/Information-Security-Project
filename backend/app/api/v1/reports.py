from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_roles
from app.core.database import get_db
from app.models.enums import UserRole
from app.services.report_service import ReportService

router = APIRouter()


@router.get("/cases/{case_id}")
def export_case_report(
    case_id: str,
    format: Literal["JSON", "CSV"] = Query(default="JSON"),
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR, check_csrf=False)),
    db: Session = Depends(get_db),
) -> Response:
    content, media_type, filename = ReportService(db).export_case_report(
        case_id=case_id,
        fmt=format,
        actor=auth.user,
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/audit")
def export_audit_report(
    format: Literal["JSON", "CSV"] = Query(default="JSON"),
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, check_csrf=False)),
    db: Session = Depends(get_db),
) -> Response:
    content, media_type, filename = ReportService(db).export_audit_report(
        fmt=format,
        actor=auth.user,
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/metrics")
def export_metrics_report(
    format: Literal["JSON", "CSV"] = Query(default="JSON"),
    auth: AuthContext = Depends(require_roles(UserRole.ADMIN, UserRole.OPERATOR, check_csrf=False)),
    db: Session = Depends(get_db),
) -> Response:
    content, media_type, filename = ReportService(db).export_metrics_report(
        fmt=format,
        actor=auth.user,
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
