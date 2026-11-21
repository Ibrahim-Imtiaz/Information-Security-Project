# IncidentFlow Architecture

## 1. System Overview

**IncidentFlow: Automated Security Response Orchestrator** is a locally hosted, simulated Security Orchestration, Automation, and Response (SOAR) platform designed with a strict layered architecture. All security actions, enrichments, and containment steps operate strictly on controlled local fixtures and never interact with external targets or host firewall/OS controls.

## 2. Layered Architecture

```
+-------------------------------------------------------------------+
| 1. Presentation Layer (React + TypeScript + Vite)                 |
|    - SOC Dashboard Shell, Navigation, Forms, Error Boundaries     |
|    - Session-aware API client (Cookie + X-CSRF-Token)             |
+---------------------------------+---------------------------------+
                                  | HTTPS/HTTP (JSON over REST)
                                  | [Trust Boundary: Browser <-> API]
+---------------------------------v---------------------------------+
| 2. API & Middleware Layer (FastAPI)                               |
|    - Request Size Limiter, Correlation ID, Security Headers       |
|    - Rate Limiter (Login & Sensitive Operations)                  |
|    - Authentication (HttpOnly Session Cookie + CSRF Verification) |
|    - RBAC Authorization Dependencies (ADMIN, OPERATOR, VIEWER)    |
|    - Strict Pydantic v2 Input/Output Validation                   |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
| 3. Service Layer                                                  |
|    - Auth, alert, playbook, approval, enrichment, report services |
|    - Workflow orchestration, idempotency, and audit events        |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
| 4. Security Engine (Controlled Domain Logic)                      |
|    - Deterministic analysis, IOC extraction, risk scoring         |
|    - Allowlisted playbook runner, approval policy                 |
|    - Mock enrichment, simulated containment, compensating rollback|
|    - Metrics calculator                                           |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
| 5. Repository & Persistence Layer (SQLAlchemy + SQLite)           |
|    - Parameterized ORM queries, Foreign Keys, Constraints         |
|    - Append-only AuditEvent repository + DB-level immutability    |
+-------------------------------------------------------------------+
```

## 3. Layer Responsibilities & Boundaries

1. **Presentation Layer (`frontend/`)**: Renders UI state, collects user input, forwards `X-CSRF-Token` headers, and hides unavailable actions for UX convenience. Never trusted as a security boundary.
2. **Middleware & API Layer (`backend/app/middleware/`, `backend/app/api/`)**: Enforces request size limits, rate limits, authentication, RBAC, CSRF checks, and schema validation before any service logic executes.
3. **Service Layer (`backend/app/services/`)**: Coordinates business workflows, enforces idempotency checks, manages database transactions, and emits sanitized audit events for every sensitive operation.
4. **Security Engine (`backend/app/security_engine/`)**: Deterministic, explainable analysis and strictly allowlisted declarative actions. The only containment effects are simulated state records; arbitrary Python or shell execution is prohibited.
5. **Repository & Persistence Layer (`backend/app/repositories/`, `backend/app/models/`)**: Encapsulates all SQLite queries via SQLAlchemy parameterized queries. Audit records are strictly append-only.
6. **Test Fixture Layer (`backend/app/fixtures/`)**: Provides deterministic, safe datasets for phishing, brute-force, malware-hash, false-positive, failed-step, approval-denial, and retry/idempotency scenarios.

## 4. Key Architectural Decisions

- **Server-Side Sessions over LocalStorage JWTs**: Storing opaque session tokens (SHA-256 hashed in SQLite) in `HttpOnly`, `SameSite=Lax` cookies prevents XSS token theft and enables immediate server-side revocation on logout or role changes.
- **Argon2id Password Hashing**: Uses `argon2-cffi` directly for memory-hard password hashing resistant to GPU cracking and compatible with Python 3.13+.
- **Append-Only Audit Trail**: Enforced at three levels: (1) no update/delete API endpoints, (2) no update/delete repository methods, and (3) SQLAlchemy ORM event hooks rejecting updates/deletes on `AuditEvent`.
- **Metadata Sanitization**: Audit logging passes all metadata through a recursive redaction filter stripping secrets (`password`, `token`, `secret`, `cookie`, `authorization`, `api_key`).
- **Versioned Playbooks**: Editing a playbook creates a new database version. Each execution stores the exact playbook ID/version and step snapshots used.
- **Approval Scoping**: An approval grants permission only for its linked containment step. A separate sensitive action requires its own approval; denial skips only the linked action.
- **Compensating Rollback**: Reversible simulated actions retain their original and applied states. Rollback records a restored-state snapshot and never deletes execution history.
- **Safe Schema Upgrade**: Startup and `python -m app.cli init-db` create missing tables and add declared SQLite columns without dropping existing records. Default playbooks are seeded by `init-db`.

## 5. End-to-End Workflow

1. Authenticated operators submit strictly validated alerts; canonical payloads, cases, idempotency records, timelines, and audit events are persisted.
2. The alert can run its matching enabled playbook automatically (the web form enables this by default) or an operator can execute one explicitly.
3. Deterministic rules produce a persisted decision with rule/version, evidence, matched indicators, severity, explanation, recommendation, and measured latency.
4. Playbook steps are run from a fixed action registry. Mock enrichment only reads local fixtures and persisted alerts.
5. A high-impact step pauses and persists an approval request. The requester cannot decide their own request unless an administrator changes the audited policy.
6. Approval resumes only the linked action; denial leaves simulated state unchanged and preserves a denial event and step history.
7. Authorized users can apply confirmed compensating rollbacks. Metrics and reports are calculated from stored workflow records.

## 6. Local Safety Boundary

There are no outbound reputation lookups, firewall integrations, operating-system account changes, user scripts, shell actions, or dynamic expression evaluation. IP blocking and account suspension only create records in the local SQLite database. Enrichment responses are labeled `SIMULATED_LOCAL_FIXTURE`.
