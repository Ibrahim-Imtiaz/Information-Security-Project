from typing import Any, Optional

from sqlalchemy.orm import Session

from app.models.entities import AuditEvent
from app.models.enums import AuditOutcome
from app.repositories.audit_repo import AuditRepository
from app.utils.sanitization import correlation_id_ctx, sanitize_metadata


class AuditService:
    """Service responsible for writing sanitized, append-only audit trail events."""

    def __init__(self, db: Session) -> None:
        self.repo = AuditRepository(db)

    def record(
        self,
        *,
        actor: str,
        actor_role: Optional[str],
        action: str,
        resource_type: str,
        resource_id: Optional[str],
        outcome: AuditOutcome,
        metadata: Optional[dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
    ) -> AuditEvent:
        corr_id = correlation_id or correlation_id_ctx.get() or "system"
        sanitized = sanitize_metadata(metadata or {})
        event = AuditEvent(
            actor=actor,
            actor_role=actor_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            sanitized_metadata=sanitized if isinstance(sanitized, dict) else {"value": sanitized},
            correlation_id=corr_id,
        )
        return self.repo.append(event)
