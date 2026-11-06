from sqlalchemy.orm import Session

from app.core.exceptions import AppError, ConflictError, NotFoundError
from app.core.security import utc_now
from app.models.entities import CaseTimelineEvent, SimulatedContainmentAction, User
from app.models.enums import (
    AuditOutcome,
    CaseStatus,
    ContainmentStatus,
    ExecutionStatus,
    RollbackStatus,
)
from app.repositories.alert_repo import CaseRepository
from app.repositories.playbook_repo import (
    ConfigRepository,
    ContainmentRepository,
    ExecutionRepository,
    PlaybookRepository,
    TimelineRepository,
)
from app.services.audit_service import AuditService
from app.utils.sanitization import correlation_id_ctx


class RollbackManager:
    """
    I. Rollback Manager: Executes compensating actions to restore simulated
    containment states or previous playbook configurations while preserving full history.
    """

    def __init__(self, db: Session) -> None:
        self.db = db
        self.containment = ContainmentRepository(db)
        self.executions = ExecutionRepository(db)
        self.cases = CaseRepository(db)
        self.timeline = TimelineRepository(db)
        self.audit = AuditService(db)
        self.configs = ConfigRepository(db)
        self.playbooks = PlaybookRepository(db)

    def rollback_containment(
        self,
        *,
        action_id: str,
        actor: User,
        reason: str,
        confirm_high_impact: bool,
    ) -> SimulatedContainmentAction:
        action = self.containment.get_by_id(action_id)
        if action is None:
            raise NotFoundError(code="CONTAINMENT_NOT_FOUND", message="Containment action not found.")

        corr_id = correlation_id_ctx.get() or "system"
        actor_label = f"user:{actor.id}:{actor.username}"

        if action.rollback_status == RollbackStatus.ROLLED_BACK:
            self.audit.record(
                actor=actor_label,
                actor_role=actor.role.value,
                action="ROLLBACK_DUPLICATE_REJECTED",
                resource_type="containment_action",
                resource_id=action.id,
                outcome=AuditOutcome.DENIED,
                metadata={"reason": "already_rolled_back"},
            )
            self.db.commit()
            raise ConflictError(
                code="ALREADY_ROLLED_BACK",
                message="This containment action has already been rolled back.",
            )

        if not action.reversible or action.status != ContainmentStatus.EXECUTED:
            self.audit.record(
                actor=actor_label,
                actor_role=actor.role.value,
                action="ROLLBACK_INVALID_STATE",
                resource_type="containment_action",
                resource_id=action.id,
                outcome=AuditOutcome.FAILURE,
                metadata={"status": action.status.value, "rollback_status": action.rollback_status.value},
            )
            self.db.commit()
            raise AppError(
                code="ACTION_NOT_REVERSIBLE",
                message="Only executed, reversible containment actions can be rolled back.",
                status_code=400,
            )

        if not confirm_high_impact:
            self.timeline.append(
                CaseTimelineEvent(
                    case_id=action.case_id,
                    execution_id=action.execution_id,
                    event_name="ROLLBACK_CONFIRMATION_REQUIRED",
                    actor=actor_label,
                    status="DENIED",
                    explanation="Rollback was not initiated because explicit high-impact confirmation was not supplied.",
                    evidence={"action_id": action.id},
                    correlation_id=corr_id,
                )
            )
            self.audit.record(
                actor=actor_label,
                actor_role=actor.role.value,
                action="ROLLBACK_CONFIRMATION_REQUIRED",
                resource_type="containment_action",
                resource_id=action.id,
                outcome=AuditOutcome.DENIED,
                metadata={"reason": reason},
            )
            self.db.commit()
            raise AppError(
                code="CONFIRMATION_REQUIRED",
                message="Explicit confirmation (`confirm_high_impact=true`) is required to roll back containment.",
                status_code=400,
            )

        self.timeline.append(
            CaseTimelineEvent(
                case_id=action.case_id,
                execution_id=action.execution_id,
                event_name="ROLLBACK_INITIATED",
                actor=actor_label,
                status="IN_PROGRESS",
                explanation=f"Initiating compensating rollback for {action.action_type} on '{action.target}'. Reason: {reason}",
                evidence={"action_id": action.id, "target": action.target},
                correlation_id=corr_id,
            )
        )

        # Apply compensating state restoration (preserving original execution & containment history)
        action.status = ContainmentStatus.ROLLED_BACK
        action.rollback_status = RollbackStatus.ROLLED_BACK
        action.rollback_state = action.original_state
        action.rolled_back_by_id = actor.id
        action.rollback_reason = reason
        action.rolled_back_at = utc_now()

        execution = self.executions.get_by_id(action.execution_id)
        if execution is not None:
            remaining_active_actions = [
                candidate
                for candidate in self.containment.list_actions(case_id=action.case_id)
                if candidate.execution_id == action.execution_id
                and candidate.id != action.id
                and candidate.status == ContainmentStatus.EXECUTED
            ]
            if not remaining_active_actions:
                execution.execution_status = ExecutionStatus.ROLLED_BACK

        case = self.cases.get_by_id(action.case_id)
        if case is not None:
            case.case_status = CaseStatus.OPEN
            case.decision = f"{case.decision or 'CONTAINED'}_ROLLED_BACK"

        self.timeline.append(
            CaseTimelineEvent(
                case_id=action.case_id,
                execution_id=action.execution_id,
                event_name="ROLLBACK_COMPLETED",
                actor=actor_label,
                status="COMPLETED",
                explanation=(
                    f"Simulated compensating rollback completed for {action.action_type} on '{action.target}'. "
                    f"Restored simulated state: {action.original_state}."
                ),
                evidence={
                    "action_id": action.id,
                    "restored_state": action.original_state,
                    "previous_state": action.new_state,
                },
                correlation_id=corr_id,
            )
        )

        self.audit.record(
            actor=actor_label,
            actor_role=actor.role.value,
            action="CONTAINMENT_ROLLED_BACK",
            resource_type="containment_action",
            resource_id=action.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"case_id": action.case_id, "target": action.target, "reason": reason},
        )
        self.db.commit()
        self.db.refresh(action)
        return action
