from sqlalchemy.orm import Session

from app.fixtures.samples import SECURITY_FIXTURES
from app.models.entities import Alert, Case, SimulatedContainmentAction
from app.models.enums import (
    ApprovalStatus,
    ContainmentStatus,
    ExecutionStatus,
    RollbackStatus,
    StepStatus,
    UserRole,
)
from app.schemas.auth import UserCreate
from app.services.auth_service import AuthService
from app.services.playbook_service import seed_default_playbooks

STRONG_PASS_ADMIN = "Admin#SecurePass2026!"
STRONG_PASS_OP = "Oper@torSecure2026!"


def _seed_participants(db: Session) -> None:
    auth = AuthService(db)
    auth.create_user(
        UserCreate(
            username="part2admin",
            email="part2admin@incidentflow.org",
            password=STRONG_PASS_ADMIN,
            role=UserRole.ADMIN,
        )
    )
    auth.create_user(
        UserCreate(
            username="part2operator",
            email="part2operator@incidentflow.org",
            password=STRONG_PASS_OP,
            role=UserRole.OPERATOR,
        )
    )
    seed_default_playbooks(db)


def _login(client, username: str, password: str) -> str:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def test_approved_playbook_workflow_and_rollback(client, db_session: Session):
    _seed_participants(db_session)
    operator_csrf = _login(client, "part2operator", STRONG_PASS_OP)

    playbooks = client.get("/api/v1/playbooks")
    assert playbooks.status_code == 200
    assert any(pb["name"] == "phishing-triage-and-contain" for pb in playbooks.json())
    assert client.get("/api/v1/playbooks/actions").status_code == 200

    payload = dict(SECURITY_FIXTURES[0]["payload"])
    payload["external_event_id"] = "evt-part2-approved"
    payload["auto_execute"] = True
    submitted = client.post(
        "/api/v1/alerts",
        json=payload,
        headers={"X-CSRF-Token": operator_csrf},
    )
    assert submitted.status_code == 201, submitted.text
    response = submitted.json()
    assert response["execution_id"]
    assert client.get("/api/v1/metrics/summary").json()["live_execution_metrics"]["active_executions"] == 1

    execution = client.get(f"/api/v1/cases/{response['case']['id']}").json()["executions"][0]
    assert execution["execution_status"] == ExecutionStatus.WAITING_APPROVAL.value
    assert any(step["step_type"] == "check_domain_reputation" and step["status"] == StepStatus.COMPLETED.value for step in execution["steps"])

    approvals = client.get("/api/v1/approvals?status=PENDING")
    assert approvals.status_code == 200
    approval = next(item for item in approvals.json() if item["execution_id"] == response["execution_id"])
    self_approval = client.post(
        f"/api/v1/approvals/{approval['id']}/approve",
        json={"decision": "APPROVED", "reason": "Not permitted as requester"},
        headers={"X-CSRF-Token": operator_csrf},
    )
    assert self_approval.status_code == 403
    assert self_approval.json()["error"]["code"] == "SELF_APPROVAL_PROHIBITED"

    admin_csrf = _login(client, "part2admin", STRONG_PASS_ADMIN)
    approved = client.post(
        f"/api/v1/approvals/{approval['id']}/approve",
        json={"decision": "APPROVED", "reason": "Evidence reviewed; permit simulated action."},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == ApprovalStatus.APPROVED.value

    case = client.get(f"/api/v1/cases/{response['case']['id']}").json()
    execution = case["executions"][0]
    assert execution["execution_status"] == ExecutionStatus.COMPLETED.value
    assert case["case_status"] == "CONTAINED"
    assert any(step["step_type"] == "simulate_account_suspension" and step["status"] == StepStatus.COMPLETED.value for step in execution["steps"])

    actions = client.get(f"/api/v1/rollback/actions?case_id={case['id']}&reversible_only=true")
    assert actions.status_code == 200
    action = actions.json()[0]
    assert action["status"] == ContainmentStatus.EXECUTED.value
    rolled_back = client.post(
        f"/api/v1/rollback/actions/{action['id']}",
        json={"reason": "Simulation completed; restore original fixture state.", "confirm_high_impact": True},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert rolled_back.status_code == 200, rolled_back.text
    assert rolled_back.json()["rollback_status"] == RollbackStatus.ROLLED_BACK.value
    assert rolled_back.json()["rollback_state"] == action["original_state"]

    report = client.get(f"/api/v1/reports/cases/{case['id']}?format=JSON")
    assert report.status_code == 200
    assert report.json()["executions"][0]["approvals"][0]["status"] == ApprovalStatus.APPROVED.value
    assert report.json()["containment_and_rollback"][0]["rollback_state"] == action["original_state"]
    assert client.get("/api/v1/metrics/summary").status_code == 200

    stored_action = db_session.get(SimulatedContainmentAction, action["id"])
    assert stored_action is not None
    assert stored_action.rollback_status == RollbackStatus.ROLLED_BACK


def test_denied_approval_skips_only_protected_action(client, db_session: Session):
    _seed_participants(db_session)
    operator_csrf = _login(client, "part2operator", STRONG_PASS_OP)
    payload = dict(SECURITY_FIXTURES[5]["payload"])
    payload["external_event_id"] = "evt-part2-denied"
    payload["auto_execute"] = True
    submitted = client.post(
        "/api/v1/alerts",
        json=payload,
        headers={"X-CSRF-Token": operator_csrf},
    )
    assert submitted.status_code == 201, submitted.text

    approval = client.get("/api/v1/approvals?status=PENDING").json()[0]
    admin_csrf = _login(client, "part2admin", STRONG_PASS_ADMIN)
    denied = client.post(
        f"/api/v1/approvals/{approval['id']}/deny",
        json={"decision": "DENIED", "reason": "The simulated target is outside this test's approval scope."},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert denied.status_code == 200, denied.text
    assert denied.json()["status"] == ApprovalStatus.DENIED.value

    case = client.get(f"/api/v1/cases/{submitted.json()['case']['id']}").json()
    assert case["case_status"] == "OPEN"
    execution = case["executions"][0]
    assert execution["execution_status"] == ExecutionStatus.COMPLETED.value
    protected_steps = [
        step
        for step in execution["steps"]
        if step["step_type"] in ("simulate_ip_block", "simulate_account_suspension")
    ]
    assert len(protected_steps) == 1
    assert protected_steps[0]["status"] == StepStatus.SKIPPED.value
    actions = client.get(f"/api/v1/rollback/actions?case_id={case['id']}")
    assert actions.status_code == 200
    assert len(actions.json()) == 1
    assert actions.json()[0]["status"] == ContainmentStatus.DENIED.value
    assert actions.json()[0]["rollback_status"] == RollbackStatus.NEVER_EXECUTED.value

    stored_case = db_session.get(Case, case["id"])
    assert stored_case is not None
    assert stored_case.case_status.value == "OPEN"


def test_fixture_metrics_use_labeled_benchmarks_only(client, db_session: Session):
    _seed_participants(db_session)
    operator_csrf = _login(client, "part2operator", STRONG_PASS_OP)

    untrusted_label = dict(SECURITY_FIXTURES[0]["payload"])
    untrusted_label["external_event_id"] = "evt-untrusted-ground-truth"
    untrusted_label["ground_truth"] = "benign"
    submitted = client.post(
        "/api/v1/alerts",
        json=untrusted_label,
        headers={"X-CSRF-Token": operator_csrf},
    )
    assert submitted.status_code == 201, submitted.text
    stored_alert = db_session.get(Alert, submitted.json()["alert"]["id"])
    assert stored_alert is not None
    assert stored_alert.ground_truth is None

    benchmark = client.post(
        "/api/v1/metrics/evaluate-fixtures",
        headers={"X-CSRF-Token": operator_csrf},
    )
    assert benchmark.status_code == 200, benchmark.text
    metrics = benchmark.json()["fixture_benchmark_metrics"]
    assert metrics["sample_count"] == 6
    assert metrics["true_positives"] == 5
    assert metrics["true_negatives"] == 1
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1_score"] == 1.0

