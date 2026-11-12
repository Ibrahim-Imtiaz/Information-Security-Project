import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.database import Base, get_db
from app.fixtures.samples import SECURITY_FIXTURES
from app.main import create_app
from app.models.enums import UserRole
from app.schemas.auth import UserCreate
from app.services.auth_service import AuthService
from app.services.playbook_service import seed_default_playbooks

ADMIN_PASSWORD = "Evaluation#Admin2026!"
OPERATOR_PASSWORD = "Evaluation#Operator2026!"


def fixture(category: str) -> dict[str, Any]:
    return next(item["payload"] for item in SECURITY_FIXTURES if item["category"] == category)


def login(client: TestClient, username: str, password: str) -> str:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    if response.status_code != 200:
        raise RuntimeError(response.text)
    return response.json()["csrf_token"]


def submit(client: TestClient, payload: dict[str, Any], csrf: str) -> dict[str, Any]:
    payload_with_execution = dict(payload)
    payload_with_execution.setdefault("auto_execute", True)
    response = client.post("/api/v1/alerts", json=payload_with_execution, headers={"X-CSRF-Token": csrf})
    if response.status_code not in (200, 201):
        return {"http_status": response.status_code, "error": response.json()}
    return response.json()


def main() -> int:
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    db = Session()

    try:
        auth = AuthService(db)
        auth.create_user(UserCreate(
            username="evaluation-admin",
            email="evaluation-admin@incidentflow.org",
            password=ADMIN_PASSWORD,
            role=UserRole.ADMIN,
        ))
        auth.create_user(UserCreate(
            username="evaluation-operator",
            email="evaluation-operator@incidentflow.org",
            password=OPERATOR_PASSWORD,
            role=UserRole.OPERATOR,
        ))
        seed_default_playbooks(db)

        app = create_app()

        def override_db():
            yield db

        app.dependency_overrides[get_db] = override_db
        results: list[dict[str, Any]] = []

        with TestClient(app, raise_server_exceptions=False) as client:
            operator_csrf = login(client, "evaluation-operator", OPERATOR_PASSWORD)
            admin_csrf = login(client, "evaluation-admin", ADMIN_PASSWORD)

            phish = fixture("phishing")
            phish_result = submit(client, dict(phish, external_event_id="T1-evaluate-phishing"), admin_csrf)
            case_id = phish_result.get("case", {}).get("id")
            case_detail = client.get(f"/api/v1/cases/{case_id}").json() if case_id else {}
            results.append({
                "test_id": "T1",
                "scenario": "Phishing alert",
                "fixture": "phishing-safe-01",
                "expected": "Detection, enrichment, explanation, and matching workflow",
                "actual": {
                    "http_status": phish_result.get("http_status"),
                    "execution_id": phish_result.get("execution_id"),
                    "case_status": case_detail.get("case_status"),
                },
                "pass": bool(case_id and case_detail.get("decisions")),
            })

            brute = dict(fixture("brute_force"), external_event_id="T2-evaluate-bruteforce")
            brute_result = submit(client, brute, admin_csrf)
            results.append({
                "test_id": "T2",
                "scenario": "Brute-force activity",
                "fixture": "brute-force-01",
                "expected": "Applicable rule and playbook triggered",
                "actual": {
                    "execution_id": brute_result.get("execution_id"),
                    "case_id": brute_result.get("case", {}).get("id"),
                },
                "pass": bool(brute_result.get("execution_id")),
            })

            malware = dict(fixture("malware_hash"), external_event_id="T3-evaluate-malware")
            malware_result = submit(client, malware, admin_csrf)
            malware_case_id = malware_result.get("case", {}).get("id")
            enrichment = client.post(
                "/api/v1/enrichment/lookup",
                json={
                    "case_id": malware_case_id,
                    "tool_name": "malware_hash",
                    "indicator_value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                },
                headers={"X-CSRF-Token": admin_csrf},
            )
            results.append({
                "test_id": "T3",
                "scenario": "Known malware hash",
                "fixture": "malware-hash-01",
                "expected": "Mock enrichment returns the known local fixture",
                "actual": {"http_status": enrichment.status_code, "body": enrichment.json() if enrichment.status_code == 201 else None},
                "pass": enrichment.status_code == 201 and "MALICIOUS" in json.dumps(enrichment.json()),
            })

            benign = dict(fixture("false_positive"), external_event_id="T4-evaluate-false-positive")
            benign_result = submit(client, benign, admin_csrf)
            benign_case_id = benign_result.get("case", {}).get("id")
            benign_detail = client.get(f"/api/v1/cases/{benign_case_id}").json() if benign_case_id else {}
            results.append({
                "test_id": "T4",
                "scenario": "False positive",
                "fixture": "false-positive-01",
                "expected": "No unnecessary containment",
                "actual": {
                    "case_status": benign_detail.get("case_status"),
                    "containment_actions": benign_detail.get("containment_actions", []),
                },
                "pass": not benign_detail.get("containment_actions"),
            })

            failed = dict(fixture("failed_step"), external_event_id="T5-evaluate-failed-step")
            failed_result = submit(client, failed, admin_csrf)
            failed_case_id = failed_result.get("case", {}).get("id")
            failed_detail = client.get(f"/api/v1/cases/{failed_case_id}").json() if failed_case_id else {}
            failed_steps = [
                step
                for execution in failed_detail.get("executions", [])
                for step in execution.get("steps", [])
            ]
            results.append({
                "test_id": "T5",
                "scenario": "Failed execution step",
                "fixture": "failed-step-01",
                "expected": "Failure recorded safely and no containment",
                "actual": {"failed_steps": [step for step in failed_steps if step.get("status") == "FAILED"]},
                "pass": any(step.get("status") == "FAILED" for step in failed_steps),
            })

            denial = dict(fixture("approval_denial"), external_event_id="T6-evaluate-denial", auto_execute=True)
            operator_csrf = login(client, "evaluation-operator", OPERATOR_PASSWORD)
            denial_result = submit(client, denial, operator_csrf)
            approval_response = client.get("/api/v1/approvals?status=PENDING")
            approval_rows = approval_response.json() if approval_response.status_code == 200 else []
            approval = next(
                (item for item in approval_rows if item["execution_id"] == denial_result.get("execution_id")),
                None,
            )
            denied = None
            if approval:
                admin_csrf = login(client, "evaluation-admin", ADMIN_PASSWORD)
                denied = client.post(
                    f"/api/v1/approvals/{approval['id']}/deny",
                    json={"decision": "DENIED", "reason": "Evaluation scenario: deny containment."},
                    headers={"X-CSRF-Token": admin_csrf},
                )
            denial_detail = client.get(f"/api/v1/cases/{denial_result.get('case', {}).get('id')}").json() if denial_result.get("case") else {}
            results.append({
                "test_id": "T6",
                "scenario": "Approval denial",
                "fixture": "approval-denial-01",
                "expected": "Protected action skipped and denial recorded",
                "actual": {
                    "http_status": denied.status_code if denied is not None else None,
                    "containment_actions": denial_detail.get("containment_actions", []),
                },
                "pass": (
                    denied is not None
                    and denied.status_code == 200
                    and bool(denial_detail.get("containment_actions"))
                    and all(
                        action.get("status") == "DENIED"
                        for action in denial_detail.get("containment_actions", [])
                    )
                ),
            })

            retry = dict(fixture("failed_step"), external_event_id="T7-evaluate-retry")
            retry_result = submit(client, retry, admin_csrf)
            retry_detail = client.get(f"/api/v1/cases/{retry_result.get('case', {}).get('id')}").json() if retry_result.get("case") else {}
            retry_executions = retry_detail.get("executions", [])
            retry_steps = [
                step
                for execution in retry_executions
                for step in execution.get("steps", [])
                if step.get("step_type") == "check_ip_reputation"
            ]
            retry_events = [
                event
                for event in retry_detail.get("timeline_events", [])
                if event.get("event_name") == "RETRY_PERFORMED"
            ]
            results.append({
                "test_id": "T7",
                "scenario": "Retryable step and retry limit",
                "fixture": "failed-step-01",
                "expected": "Configured retry limit is honored, attempts are recorded, and the step fails safely",
                "actual": {
                    "first_replay": retry_result.get("idempotent_replay"),
                    "execution_count": len(retry_executions),
                    "retry_count": retry_executions[0].get("retry_count") if retry_executions else None,
                    "retry_events": len(retry_events),
                    "step_attempts": retry_steps[0].get("output_summary", {}).get("attempts") if retry_steps else None,
                    "step_status": retry_steps[0].get("status") if retry_steps else None,
                },
                "pass": (
                    len(retry_executions) == 1
                    and retry_executions[0].get("retry_count") == 2
                    and len(retry_events) == 2
                    and bool(retry_steps)
                    and retry_steps[0].get("output_summary", {}).get("attempts") == 3
                    and retry_steps[0].get("status") == "FAILED"
                ),
            })

            idempotent_payload = dict(fixture("retry_idempotency"), external_event_id="T8-evaluate-idempotency")
            first = submit(client, idempotent_payload, admin_csrf)
            second = submit(client, idempotent_payload, admin_csrf)
            results.append({
                "test_id": "T8",
                "scenario": "Repeated identical alert",
                "fixture": "retry-idempotency-01",
                "expected": "Second submission is an idempotent replay",
                "actual": {
                    "first_replay": first.get("idempotent_replay"),
                    "second_replay": second.get("idempotent_replay"),
                    "same_case": first.get("case", {}).get("id") == second.get("case", {}).get("id"),
                },
                "pass": second.get("idempotent_replay") is True and first.get("case", {}).get("id") == second.get("case", {}).get("id"),
            })

            metrics_response = client.post("/api/v1/metrics/evaluate-fixtures", headers={"X-CSRF-Token": admin_csrf})
            metrics = metrics_response.json() if metrics_response.status_code == 200 else {}

        report = {
            "methodology": "Controlled local fixtures; no external services or real containment.",
            "scenarios": results,
            "metrics": metrics,
            "summary": {
                "total": len(results),
                "passed": sum(1 for item in results if item["pass"]),
                "failed": sum(1 for item in results if not item["pass"]),
            },
        }
        output = Path(__file__).resolve().parents[2] / "docs" / "evaluation_results.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        return 0 if report["summary"]["failed"] == 0 else 1
    finally:
        db.close()
        engine.dispose()
        if os.path.exists(db_path):
            os.remove(db_path)


if __name__ == "__main__":
    raise SystemExit(main())
