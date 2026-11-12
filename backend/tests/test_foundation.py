import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.exceptions import ImmutableRecordError
from app.core.security import verify_password
from app.fixtures.samples import SECURITY_FIXTURES
from app.models.entities import AuditEvent, User
from app.models.enums import AuditOutcome, UserRole
from app.schemas.auth import UserCreate
from app.services.audit_service import AuditService
from app.services.auth_service import AuthService
from app.services.report_service import ReportService

STRONG_PASS_ADMIN = "Admin#SecurePass2026!"
STRONG_PASS_OP = "Oper@torSecure2026!"
STRONG_PASS_VIEW = "Viewer#Secure2026!"


def _seed_users(db: Session) -> dict[str, User]:
    auth_svc = AuthService(db)
    admin = auth_svc.create_user(
        UserCreate(
            username="secadmin",
            email="secadmin@incidentflow.org",
            password=STRONG_PASS_ADMIN,
            role=UserRole.ADMIN,
        )
    )
    operator = auth_svc.create_user(
        UserCreate(
            username="socanalyst",
            email="socanalyst@incidentflow.org",
            password=STRONG_PASS_OP,
            role=UserRole.OPERATOR,
        )
    )
    viewer = auth_svc.create_user(
        UserCreate(
            username="auditorview",
            email="auditorview@incidentflow.org",
            password=STRONG_PASS_VIEW,
            role=UserRole.VIEWER,
        )
    )
    return {"admin": admin, "operator": operator, "viewer": viewer}


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["csrf_token"]


def test_health_endpoint(client: TestClient):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["database"] == "connected"
    assert "X-Correlation-ID" in resp.headers
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_password_hashing_and_protected_routes_require_auth(client: TestClient, db_session: Session):
    users = _seed_users(db_session)
    admin = users["admin"]
    assert admin.password_hash != STRONG_PASS_ADMIN
    assert admin.password_hash.startswith("$argon2id$")
    assert verify_password(STRONG_PASS_ADMIN, admin.password_hash)

    for path in ["/api/v1/auth/me", "/api/v1/alerts", "/api/v1/cases", "/api/v1/users", "/api/v1/audit-events"]:
        resp = client.get(path)
        assert resp.status_code == 401
        assert resp.json()["error"]["code"] == "AUTH_REQUIRED"


def test_login_logout_and_csrf_protection(client: TestClient, db_session: Session):
    _seed_users(db_session)
    csrf = _login(client, "socanalyst", STRONG_PASS_OP)

    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["user"]["username"] == "socanalyst"

    # Missing CSRF token on POST must fail with 403
    sample_payload = SECURITY_FIXTURES[0]["payload"]
    no_csrf_resp = client.post("/api/v1/alerts", json=sample_payload)
    assert no_csrf_resp.status_code == 403
    assert no_csrf_resp.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

    # Logout with CSRF revokes session
    logout_resp = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_resp.status_code == 200

    # Session is now invalid
    me_after = client.get("/api/v1/auth/me")
    assert me_after.status_code == 401


def test_rbac_enforcement_across_roles(client: TestClient, db_session: Session):
    _seed_users(db_session)

    # VIEWER cannot submit alerts, cannot read users or audit logs
    viewer_csrf = _login(client, "auditorview", STRONG_PASS_VIEW)
    sample_payload = SECURITY_FIXTURES[0]["payload"]
    r_alert = client.post("/api/v1/alerts", json=sample_payload, headers={"X-CSRF-Token": viewer_csrf})
    assert r_alert.status_code == 403
    assert r_alert.json()["error"]["code"] == "FORBIDDEN"

    assert client.get("/api/v1/users").status_code == 403
    assert client.get("/api/v1/audit-events").status_code == 403
    assert client.get("/api/v1/fixtures").status_code == 403

    # OPERATOR cannot access admin endpoints
    _login(client, "socanalyst", STRONG_PASS_OP)
    assert client.get("/api/v1/users").status_code == 403
    assert client.get("/api/v1/audit-events").status_code == 403
    assert client.get("/api/v1/fixtures").status_code == 200

    # ADMIN can access /users and /audit-events
    _login(client, "secadmin", STRONG_PASS_ADMIN)
    assert client.get("/api/v1/users").status_code == 200
    assert client.get("/api/v1/audit-events").status_code == 200


def test_end_to_end_alert_submission_idempotency_and_audit(client: TestClient, db_session: Session):
    _seed_users(db_session)
    op_csrf = _login(client, "socanalyst", STRONG_PASS_OP)
    sample_payload = SECURITY_FIXTURES[1]["payload"]

    # Submit sample brute-force alert
    resp = client.post("/api/v1/alerts", json=sample_payload, headers={"X-CSRF-Token": op_csrf})
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["idempotent_replay"] is False
    assert data["alert"]["external_event_id"] == sample_payload["external_event_id"]
    assert data["alert"]["processing_status"] == "VALIDATED"
    assert data["case"]["case_status"] == "OPEN"
    assert data["case"]["decision"] == "PENDING_ANALYSIS"

    # Identical replay returns 200 with idempotent_replay=True
    replay = client.post("/api/v1/alerts", json=sample_payload, headers={"X-CSRF-Token": op_csrf})
    assert replay.status_code == 200
    assert replay.json()["idempotent_replay"] is True
    assert replay.json()["case"]["id"] == data["case"]["id"]

    # Same external_event_id with modified payload triggers 409 conflict
    tampered = dict(sample_payload)
    tampered["title"] = "Tampered title for existing event id"
    conflict = client.post("/api/v1/alerts", json=tampered, headers={"X-CSRF-Token": op_csrf})
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT"

    # Admin verifies audit events recorded
    _login(client, "secadmin", STRONG_PASS_ADMIN)
    audit_resp = client.get("/api/v1/audit-events")
    assert audit_resp.status_code == 200
    actions = [ev["action"] for ev in audit_resp.json()]
    assert "ALERT_SUBMITTED" in actions
    assert "CASE_CREATED" in actions
    assert "ALERT_IDEMPOTENT_REPLAY" in actions


def test_login_rate_limiting(client: TestClient, db_session: Session):
    _seed_users(db_session)
    for _ in range(10):
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "socanalyst", "password": "WrongPassword123!"},
        )
        assert resp.status_code == 401

    blocked = client.post(
        "/api/v1/auth/login",
        json={"username": "socanalyst", "password": "WrongPassword123!"},
    )
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert "Retry-After" in blocked.headers


def test_oversized_payload_and_sql_injection_inputs(client: TestClient, db_session: Session):
    _seed_users(db_session)
    op_csrf = _login(client, "socanalyst", STRONG_PASS_OP)

    # Oversized body > 1 MiB
    huge_payload = {
        "external_event_id": "evt-huge-001",
        "source": "sim",
        "alert_type": "test",
        "severity": "LOW",
        "title": "Oversized test",
        "description": "A" * (1_100_000),
    }
    resp_huge = client.post("/api/v1/alerts", json=huge_payload, headers={"X-CSRF-Token": op_csrf})
    assert resp_huge.status_code == 413
    assert resp_huge.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"

    # SQL injection string in description is parameterized safely and never executed
    sqli_payload = {
        "external_event_id": "evt-sqli-safe-001",
        "source": "sim-waf",
        "alert_type": "sqli_probe",
        "severity": "MEDIUM",
        "title": "SQLi probe in parameter",
        "description": "'; DROP TABLE users; --",
        "indicators": {"source_ip": "192.0.2.99"},
    }
    resp_sqli = client.post("/api/v1/alerts", json=sqli_payload, headers={"X-CSRF-Token": op_csrf})
    assert resp_sqli.status_code == 201
    assert db_session.query(User).count() == 3


def test_audit_log_immutability_and_secret_redaction(db_session: Session):
    audit_svc = AuditService(db_session)
    ev = audit_svc.record(
        actor="user:test",
        actor_role="ADMIN",
        action="TEST_REDACTION",
        resource_type="config",
        resource_id="cfg-1",
        outcome=AuditOutcome.SUCCESS,
        metadata={
            "password": "PlaintextSecretPassword!",
            "nested": {"api_key": "sk-secret-123", "safe_field": "ok"},
        },
    )
    db_session.commit()

    assert ev.sanitized_metadata["password"] == "[REDACTED]"
    assert ev.sanitized_metadata["nested"]["api_key"] == "[REDACTED]"
    assert ev.sanitized_metadata["nested"]["safe_field"] == "ok"

    # Attempt to update append-only audit event must fail
    ev.action = "TAMPERED"
    with pytest.raises(ImmutableRecordError):
        db_session.flush()
    db_session.rollback()

    # Attempt to delete append-only audit event must fail
    stored = db_session.get(AuditEvent, ev.id)
    assert stored is not None
    db_session.delete(stored)
    with pytest.raises(ImmutableRecordError):
        db_session.flush()
    db_session.rollback()


def test_csv_export_neutralizes_spreadsheet_formula_prefixes(db_session: Session):
    dangerous = ["=HYPERLINK(\"https://example.invalid\")", "+cmd", "-1+1", "@SUM(A1:A2)", "\tSAFE"]
    for value in dangerous:
        assert ReportService(db_session)._sanitize_csv_cell(value).startswith("'")
    assert ReportService(db_session)._sanitize_csv_cell("normal report text") == "normal report text"
    assert ReportService(db_session)._sanitize_csv_cell(None) == ""


def test_production_rejects_insecure_session_cookies(monkeypatch):
    from app.core.config import Settings
    from app.main import create_app

    monkeypatch.setattr(
        "app.main.get_settings",
        lambda: Settings(app_env="production", cookie_secure=False),
    )
    with pytest.raises(RuntimeError, match="COOKIE_SECURE must be true"):
        create_app()
