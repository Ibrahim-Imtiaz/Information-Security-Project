from sqlalchemy.orm import Session

from app.core.exceptions import AuthorizationError
from app.models.entities import ApprovalRequest, User
from app.models.enums import UserRole
from app.repositories.playbook_repo import ConfigRepository


class ApprovalPolicyEvaluator:
    """
    F. Approval Policy Evaluator: Enforces role eligibility and separation-of-duties
    before any human approval decision can be recorded.
    """

    PERMITTED_ROLES = {UserRole.ADMIN, UserRole.OPERATOR}
    SELF_APPROVAL_SETTING_KEY = "allow_self_approval"

    def __init__(self, db: Session) -> None:
        self.config_repo = ConfigRepository(db)

    def is_self_approval_allowed(self) -> bool:
        setting = self.config_repo.get_setting(self.SELF_APPROVAL_SETTING_KEY)
        if setting and isinstance(setting.value, dict):
            return bool(setting.value.get("enabled", False))
        return False

    def validate_approver(self, *, actor: User, request_obj: ApprovalRequest) -> None:
        if actor.role not in self.PERMITTED_ROLES:
            raise AuthorizationError(
                code="FORBIDDEN",
                message="You do not have permission to approve or deny security actions.",
            )

        if actor.id == request_obj.requested_by_id and not self.is_self_approval_allowed():
            raise AuthorizationError(
                code="SELF_APPROVAL_PROHIBITED",
                message=(
                    "Separation-of-duties violation: users cannot approve or deny their own requests "
                    "unless explicitly enabled by an administrator policy."
                ),
            )
