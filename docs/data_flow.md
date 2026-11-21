# IncidentFlow Data Flow & Trust Boundaries

## 1. Trust Boundaries

| Boundary | Description | Controls Enforced |
|---|---|---|
| **TB-1: Browser <-> FastAPI** | Untrusted client requests crossing from the browser or local HTTP client into the API server. | Request body size limit, rate limiting, CORS origin whitelist, Security headers. |
| **TB-2: Authentication & CSRF** | Distinguishes anonymous callers from verified principals and defends state-changing calls against CSRF. | `HttpOnly` session cookie lookup (SHA-256 token hash), expiry & revocation check, `X-CSRF-Token` constant-time match. |
| **TB-3: Authorization (RBAC)** | Separates `ADMIN`, `OPERATOR`, and `VIEWER` capabilities per endpoint. | Server-side `require_roles(...)` dependency; generic `403 FORBIDDEN` responses. |
| **TB-4: Security Engine <-> Fixtures** | Separates alert evaluation/enrichment from external networks. | All enrichment and containment steps operate exclusively against controlled local fixtures. |
| **TB-5: Persistence & Audit Store** | Separates domain processing from stored records and immutable compliance logs. | Parameterized SQLAlchemy queries, FK constraints, append-only `AuditEvent` hooks, secret redaction. |

## 2. End-to-End Data Flow Diagram

```mermaid
flowchart LR
    Browser["Browser (React UI)<br/>Untrusted Client"]
    Fixtures["Test Fixtures<br/>(Safe Local JSON Samples)"]
    User["User / Browser"]
    Reports["JSON / CSV Reports"]

    subgraph TB1["TB-1 & TB-2: API Perimeter & Auth Boundary"]
        MW["Middleware<br/>(Size Limit, Correlation ID, Rate Limit, Headers)"]
        Auth["Auth & CSRF Guard<br/>(Session Cookie + X-CSRF-Token)"]
        RBAC["RBAC & Pydantic Validation<br/>(ADMIN / OPERATOR / VIEWER)"]
    end

    subgraph TB3["Application Core"]
        Svc["Service Layer<br/>(AlertService, AuthService, AuditService)"]
        Engine["Security Engine<br/>(Normalizer, Rule Eval [P2], Playbooks [P2])"]
    end

    subgraph TB4["TB-5: Persistence Layer (SQLite)"]
        AppDB[("Application Tables<br/>Users, Alerts, Cases, Playbooks,<br/>Executions, Approvals, Idempotency")]
        AuditDB[("Audit Repository<br/>Append-Only AuditEvents")]
    end

    Browser -- "HTTPS/HTTP JSON + Cookie + CSRF" --> MW
    MW --> Auth
    Auth --> RBAC
    RBAC --> Svc
    Fixtures -. "Controlled Sample Inputs / Mock Intel" .-> Engine
    Svc --> Engine
    Engine -- "Normalized Alert / Decision" --> Svc
    Svc -- "Parameterized SQLAlchemy" --> AppDB
    Svc -- "Sanitized Metadata + Correlation ID" --> AuditDB
    Svc -- "Sanitized DTOs + Error Envelope" --> Browser
    Svc -- "Case, Audit, Metrics Reports" --> Reports
    Reports -. "Audited export metadata" .-> AuditDB
```

## 3. Alert Submission and Automated Response Flow

1. Authenticated `OPERATOR` or `ADMIN` submits `POST /api/v1/alerts` with JSON payload and `X-CSRF-Token`.
2. Middleware assigns `X-Correlation-ID`, verifies `Content-Length <= MAX_REQUEST_BODY_BYTES`, and checks rate limit.
3. Auth guard hashes the `incidentflow_session` cookie, loads the active `UserSession` and `User`, and verifies `X-CSRF-Token`.
4. RBAC guard verifies role is `ADMIN` or `OPERATOR` (rejects `VIEWER` with generic `403 FORBIDDEN`).
5. Pydantic validates input fields with `extra="forbid"`.
6. `AlertService` computes a SHA-256 request fingerprint and checks `IdempotencyRecord` (and `alerts.external_event_id`) to prevent replay/duplicate processing.
7. `security_engine.normalizer` builds a canonical `NormalizedAlert`.
8. Inside a transaction, `AlertService` persists the normalized `Alert`, initial `Case`, `IdempotencyRecord`, timeline entries, and append-only audit events.
9. If automatic execution is selected, the engine chooses the latest matching enabled playbook; otherwise an authorized operator can explicitly analyze or execute a case.
10. The rule engine evaluates only deterministic local rules and fixture intelligence, then persists a `SecurityDecisionRecord` containing evidence, thresholds, explanation, recommendation, and measured latency.
11. The executor snapshots playbook version and ordered steps. Each mock lookup, retry, step result, and decision is persisted as an execution record and case timeline event.
12. Sensitive containment pauses at an `ApprovalRequest`. A permitted approver must satisfy the separation-of-duties policy. Approval resumes only the linked containment step; denial records the reason and skips the protected step without changing simulated state.
13. An executed simulated action stores original/applied states. A confirmed rollback writes a compensating restored-state snapshot and preserves the original action and execution history.
14. Metrics query persisted records and keep fixture benchmark results separate from live operational data. Reports serialize sanitized case evidence and are audited.

An exact idempotent replay returns its existing alert/case/execution outcome and never creates another execution. A conflicting payload for the same key returns a stable `409` error.

## 4. Action and External-Effect Boundary

Playbook configurations accept only the fixed action registry in `schemas/playbook.py`. Enrichment data comes from in-process local dictionaries and the SQLite alert table; there are no external API calls. Containment and rollback only update local simulation records and never interact with host accounts, firewall configuration, or network targets.
