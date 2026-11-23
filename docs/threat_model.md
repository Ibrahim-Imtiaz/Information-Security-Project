# IncidentFlow Threat Model

## 1. Scope & Assumptions

IncidentFlow runs locally on a workstation (`127.0.0.1`) to simulate SOC alert triage, playbook execution, approval gates, and audit reporting. Even in a local environment, the application enforces production-grade application security controls across all trust boundaries.

## 2. Threat Matrix (10 Identified Threats & Mitigations)

| # | Threat | STRIDE Category | Attack Vector / Risk | Implemented Mitigation | Verification |
|---|---|---|---|---|---|
| **1** | **Unauthorized Access** | Spoofing / Info Disclosure | Unauthenticated callers accessing cases, alerts, users, or audit endpoints. | All non-public routes require a valid server-side session (`incidentflow_session` cookie). Tokens are 256-bit CSPRNG values stored as SHA-256 hashes in SQLite with strict expiration (`SESSION_TTL_MINUTES`). | `test_protected_routes_require_auth` |
| **2** | **Privilege Escalation** | Elevation of Privilege | A `VIEWER` or `OPERATOR` attempts admin actions (user creation, role change, audit log read) or directly calls restricted endpoints bypassing UI checks. | Every protected endpoint enforces server-side RBAC via `require_roles(...)`. Generic `403 FORBIDDEN` returned without revealing internal state. | `test_rbac_enforcement` |
| **3** | **SQL Injection** | Tampering / Info Disclosure | Malicious SQL payloads in alert fields, query filters, or login identifiers. | Exclusively parameterized queries via SQLAlchemy ORM (`select(...).where(...)`); zero raw string-interpolated SQL; strict Pydantic validation of identifiers and enums. | `test_sql_injection_inputs` |
| **4** | **Cross-Site Scripting (XSS)** | Tampering / Spoofing | Untrusted alert payloads containing `<script>` or event handlers rendered in the SOC dashboard. | React escapes JSX text nodes by default; no `dangerouslySetInnerHTML` anywhere; API sets `X-Content-Type-Options: nosniff` and `Content-Security-Policy`; session cookies are `HttpOnly`. | Code review + React escaping |
| **5** | **Cross-Site Request Forgery (CSRF)** | Spoofing / Tampering | Malicious third-party site triggers state-changing POST/PATCH/DELETE requests using victim's browser session cookie. | `SameSite=Lax` cookies paired with per-session cryptographic `X-CSRF-Token` validation (`hmac.compare_digest`) on all authenticated state-changing requests. | `test_csrf_protection` |
| **6** | **Brute-Force Login Attempts** | Spoofing / DoS | Automated credential stuffing or password guessing against `/api/v1/auth/login`. | Sliding-window rate limiting per IP and username on `/auth/login`, account temporary lockout after consecutive failures, and Argon2id memory-hard password hashing. | `test_login_rate_limiting` |
| **7** | **Malicious or Oversized Input** | DoS / Tampering | Deeply nested/oversized JSON payloads exhausting memory or injecting unexpected model attributes. | Middleware rejects bodies exceeding `MAX_REQUEST_BODY_BYTES` (HTTP 413); Pydantic models enforce `extra="forbid"`, explicit string length caps, and strict enum/type checks. | `test_oversized_payload_rejected` |
| **8** | **Sensitive Information Leakage via Logs / Errors** | Info Disclosure | Passwords, session tokens, stack traces, or SQLite schema paths leaked in API errors or audit logs. | Global exception handler emits generic error envelopes with `correlation_id` only; `AuditService` recursively redacts sensitive keys (`password`, `token`, `secret`, `cookie`, `authorization`) before persistence. | `test_audit_redacts_secrets` & `test_error_envelope` |
| **9** | **Replay or Duplicate Submissions** | Tampering / Repudiation | Duplicate webhook/alert deliveries creating duplicate cases or triggering repeated containment actions. | Alerts require `external_event_id` (and optional `Idempotency-Key` header). `IdempotencyRecord` stores SHA-256 request fingerprint; identical replays return the stored outcome, while conflicting payloads for the same key are rejected (`409 CONFLICT`). | `test_alert_idempotency` |
| **10** | **Unauthorized Approval or Execution** | Elevation of Privilege / Tampering | An analyst approving their own containment request, an unauthorized role initiating a workflow, or arbitrary code running inside a playbook. | Server-side role guards; separation-of-duties unless an audited administrator setting permits self-approval; fixed action allowlist and per-action approval grants. | `test_approved_playbook_workflow_and_rollback`, `test_denied_approval_skips_only_protected_action` |

## 3. Additional Hardening Controls

- **Zero Hardcoded Credentials**: Admin creation uses an interactive CLI or explicit environment variables (`INCIDENTFLOW_ADMIN_*`)—no default passwords exist in source code.
- **Append-Only Audit Log**: Protected by API design, repository encapsulation, and SQLAlchemy `before_update`/`before_delete` hooks.
- **Simulation Boundary**: Reputation tools use local fixtures only. Containment and rollback modify local simulation records, never real endpoints or host firewall/account state.
- **Execution Replay Protection**: Alert replay returns persisted results without another execution; a case with an active execution cannot be started a second time.
- **Approval Scope**: Each approval is linked to exactly one containment step; subsequent high-impact actions require their own approval.
- **Schema Upgrade Safety**: Existing SQLite records are preserved using additive migrations rather than database recreation.
- **CSV Export Injection**: Case, audit, and metrics CSV fields that begin with formula or whitespace prefixes are apostrophe-neutralized before `csv.writer` output.
- **Session Cookie Residual Risk**: Local HTTP development intentionally uses a configurable cookie. Production startup rejects `COOKIE_SECURE=false`; deployment should use HTTPS and a trusted reverse proxy.
