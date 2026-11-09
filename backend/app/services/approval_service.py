from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, NotFoundError
from app.core.security import utc_now
from app.models.entities import ApprovalRequest, User
from app.models.enums import ApprovalStatus, AuditOutcome
from app.repositories.playbook_repo import ApprovalRepository, ExecutionRepository
from app.repositories.user_repo import UserRepository
from app.schemas.approval import ApprovalDecisionRequest, ApprovalRequestOut
from app.security_engine.approval_policy import ApprovalPolicyEvaluator
from app.security_engine.playbook_executor import PlaybookExecutor
from app.services.audit_service import AuditService


class ApprovalService:
    def __init__(self, db: Session) -> None:
        self.db = db
        self.approvals = ApprovalRepository(db)
        self.executions = ExecutionRepository(db)
        self.users = UserRepository(db)
        self.policy = ApprovalPolicyEvaluator(db)
        self.audit = AuditService(db)

    def _to_out(self, req: ApprovalRequest) -> ApprovalRequestOut:
        req_user = self.users.get_by_id(req.requested_by_id)
        dec_user = self.users.get_by_id(req.decided_by_id) if req.decided_by_id else None
        exec_obj = self.executions.get_by_id(req.execution_id)
        return ApprovalRequestOut(
            id=req.id,
            execution_id=req.execution_id,
            step_id=req.step_id,
            requested_action=req.requested_action,
            target=req.target,
            action_parameters=req.action_parameters,
            requested_by_id=req.requested_by_id,
            decided_by_id=req.decided_by_id,
            status=req.status,
            reason=req.reason,
            created_at=req.created_at,
            decided_at=req.decided_at,
            case_id=exec_obj.case_id if exec_obj else None,
            requested_by_username=req_user.username if req_user else None,
            decided_by_username=dec_user.username if dec_user else None,
        )

    def list_approvals(self, status: ApprovalStatus | None = None) -> list[ApprovalRequestOut]:
        items = self.approvals.list_requests(status=status)
        return [self._to_out(item) for item in items]

    def get_approval(self, approval_id: str) -> ApprovalRequestOut:
        req = self.approvals.get_by_id(approval_id)
        if req is None:
            raise NotFoundError(code="APPROVAL_NOT_FOUND", message="Approval request not found.")
        return self._to_out(req)

    def decide(
        self,
        *,
        approval_id: str,
        payload: ApprovalDecisionRequest,
        actor: User,
    ) -> ApprovalRequestOut:
        req = self.approvals.get_by_id(approval_id)
        if req is None:
            raise NotFoundError(code="APPROVAL_NOT_FOUND", message="Approval request not found.")

        if req.status != ApprovalStatus.PENDING:
            raise ConflictError(
                code="APPROVAL_ALREADY_DECIDED",
                message=f"Approval request has already been {req.status.value.lower()}.",
            )

        self.policy.validate_approver(actor=actor, request_obj=req)

        approved = payload.decision == "APPROVED"
        req.status = ApprovalStatus.APPROVED if approved else ApprovalStatus.DENIED
        req.decided_by_id = actor.id
        req.decided_at = utc_now()
        req.reason = payload.reason.strip()

        self.audit.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="APPROVAL_APPROVED" if approved else "APPROVAL_DENIED",
            resource_type="approval_request",
            resource_id=req.id,
            outcome=AuditOutcome.SUCCESS if approved else AuditOutcome.DENIED,
            metadata={
                "execution_id": req.execution_id,
                "requested_action": req.requested_action,
                "target": req.target,
                "reason": req.reason,
            },
        )
        self.db.flush()

        PlaybookExecutor(self.db).resume_after_approval(
            approval=req,
            decider=actor,
            approved=approved,
            reason=req.reason,
        )
        self.db.refresh(req)
        return self._to_out(req)
