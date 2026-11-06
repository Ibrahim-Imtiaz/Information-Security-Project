from typing import Any

from sqlalchemy.orm import Session

from app.models.entities import SimulatedContainmentAction
from app.models.enums import ContainmentStatus, RollbackStatus
from app.repositories.playbook_repo import ContainmentRepository


class ContainmentSimulator:
    """
    H. Simulated Containment Engine: Records purely simulated containment state
    transitions without touching host firewalls, OS accounts, or external systems.
    """

    def __init__(self, db: Session) -> None:
        self.repo = ContainmentRepository(db)

    def execute_simulated_action(
        self,
        *,
        execution_id: str,
        case_id: str,
        step_id: str,
        action_type: str,
        target: str,
    ) -> SimulatedContainmentAction:
        if action_type == "simulate_ip_block":
            original_state: dict[str, Any] = {
                "target": target,
                "firewall_policy": "ALLOW",
                "simulated_scope": "LOCAL_FIXTURE_FIREWALL",
            }
            new_state: dict[str, Any] = {
                "target": target,
                "firewall_policy": "SIMULATED_DENY",
                "simulated_scope": "LOCAL_FIXTURE_FIREWALL",
            }
        elif action_type == "simulate_account_suspension":
            original_state = {
                "target": target,
                "account_status": "ACTIVE",
                "simulated_scope": "LOCAL_FIXTURE_DIRECTORY",
            }
            new_state = {
                "target": target,
                "account_status": "SIMULATED_SUSPENDED",
                "simulated_scope": "LOCAL_FIXTURE_DIRECTORY",
            }
        else:
            raise ValueError(f"Unsupported containment action type: {action_type}")

        record = SimulatedContainmentAction(
            execution_id=execution_id,
            case_id=case_id,
            step_id=step_id,
            action_type=action_type,
            target=target,
            reversible=True,
            original_state=original_state,
            new_state=new_state,
            status=ContainmentStatus.EXECUTED,
            rollback_status=RollbackStatus.NOT_ROLLED_BACK,
        )
        return self.repo.create(record)

    def record_blocked_by_denial(
        self,
        *,
        execution_id: str,
        case_id: str,
        step_id: str | None,
        action_type: str,
        target: str,
        reason: str,
    ) -> SimulatedContainmentAction:
        record = SimulatedContainmentAction(
            execution_id=execution_id,
            case_id=case_id,
            step_id=step_id,
            action_type=action_type,
            target=target,
            reversible=False,
            original_state={"target": target, "state": "UNCHANGED"},
            new_state={"target": target, "state": "BLOCKED_BY_APPROVAL_DENIAL", "reason": reason},
            status=ContainmentStatus.DENIED,
            rollback_status=RollbackStatus.NEVER_EXECUTED,
        )
        return self.repo.create(record)
