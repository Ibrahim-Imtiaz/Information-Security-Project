# IncidentFlow API Design

Base path: `/api/v1`. State-changing authenticated requests require `X-CSRF-Token`. Responses include `X-Correlation-ID` and safe API errors use the standard error envelope.

## Authentication and Foundation

| Method | Path | Roles | Purpose |
|---|---|---|---|
| `GET` | `/health` | Public | Liveness and database readiness. |
| `POST` | `/auth/login` | Public, rate-limited | Verify credentials and issue the HttpOnly session cookie plus CSRF token. |
| `POST` | `/auth/logout` | Authenticated | Revoke the current session. |
| `GET` | `/auth/me` | Authenticated | Return the active principal and CSRF token. |
| `GET/POST` | `/users` | `ADMIN` | List and create user accounts. |
| `PATCH` | `/users/{user_id}` | `ADMIN` | Update a user account. |
| `GET` | `/fixtures` | `ADMIN`, `OPERATOR` | List safe local test fixtures. |
| `GET` | `/audit-events` | `ADMIN` | Query append-only audit events. |

## Alerts and Cases

| Method | Path | Roles | Purpose |
|---|---|---|---|
| `POST` | `/alerts` | `ADMIN`, `OPERATOR` | Validate/normalize an alert, enforce idempotency, create its case, and optionally execute the matching playbook. Rate-limited. |
| `GET` | `/alerts[?alert_type&severity&limit&offset]` | All roles | List stored alerts. |
| `GET` | `/alerts/{alert_id}` | All roles | Retrieve a stored alert. |
| `GET` | `/cases[?search&severity&status&alert_type&date_from&date_to]` | All roles | Search and filter cases. |
| `GET` | `/cases/{case_id}` | All roles | Retrieve case, decision, execution, enrichment, and containment details. |
| `GET` | `/cases/{case_id}/timeline` | All roles | Retrieve chronological persisted events. |
| `POST` | `/cases/{case_id}/analyze` | `ADMIN`, `OPERATOR` | Run deterministic analysis and persist the decision. |
| `POST` | `/cases/{case_id}/execute` | `ADMIN`, `OPERATOR` | Execute a selected or matching enabled playbook; optional body: `{"playbook_id":"..."}`. |

## Playbooks, Approvals, and Enrichment

| Method | Path | Roles | Purpose |
|---|---|---|---|
| `GET` | `/playbooks` | All roles | List playbook versions. |
| `GET` | `/playbooks/actions` | All roles | List the fixed action allowlist. |
| `GET` | `/playbooks/{playbook_id}` | All roles | Retrieve one version. |
| `POST` | `/playbooks` | `ADMIN` | Create playbook version 1. |
| `PUT` | `/playbooks/{playbook_id}` | `ADMIN` | Create a new immutable version. |
| `PATCH` | `/playbooks/{playbook_id}/toggle` | `ADMIN` | Enable or disable a playbook version family. |
| `POST` | `/playbooks/validate` | `ADMIN`, `OPERATOR` | Validate declarative configuration. |
| `POST` | `/playbooks/{playbook_id}/execute` | `ADMIN`, `OPERATOR` | Execute a specified version for a case. |
| `GET` | `/approvals[?status]` | All roles | List requests and decision history. |
| `GET` | `/approvals/{approval_id}` | All roles | Retrieve an approval. |
| `POST` | `/approvals/{approval_id}/approve` | `ADMIN`, `OPERATOR` | Approve; separation-of-duties policy applies. |
| `POST` | `/approvals/{approval_id}/deny` | `ADMIN`, `OPERATOR` | Deny; a reason is required and the protected step is skipped. |
| `POST` | `/enrichment/lookup` | `ADMIN`, `OPERATOR` | Run a local simulated lookup. |
| `GET` | `/enrichment/case/{case_id}` | All roles | Retrieve stored enrichment results. |

Supported enrichment tool names: `ip_reputation`, `domain_reputation`, `malware_hash`, and `related_event_correlation`. Results identify `SIMULATED_LOCAL_FIXTURE`; no external intelligence service is contacted.

## Rollback, Metrics, Reports, and Policy

| Method | Path | Roles | Purpose |
|---|---|---|---|
| `GET` | `/rollback/actions[?case_id&reversible_only]` | All roles | List simulated containment actions. |
| `GET` | `/rollback/actions/{action_id}` | All roles | Retrieve action and rollback state. |
| `POST` | `/rollback/actions/{action_id}` | `ADMIN`, `OPERATOR` | Confirm a simulated compensating rollback. |
| `GET` | `/rollback/config-history` | `ADMIN` | List configuration change history. |
| `POST` | `/rollback/config-history/{history_id}/restore` | `ADMIN` | Restore a playbook snapshot as a new version. |
| `GET` | `/metrics/summary` | All roles | Return stored operational and benchmark metrics. |
| `GET` | `/metrics/classification` | All roles | Return classification metrics. |
| `GET` | `/metrics/executions` | All roles | Return execution metrics. |
| `GET` | `/metrics/history` | All roles | Return historical daily measurements. |
| `POST` | `/metrics/evaluate-fixtures` | `ADMIN`, `OPERATOR` | Persist and evaluate the controlled benchmark batch. |
| `GET` | `/reports/cases/{case_id}?format=JSON\|CSV` | `ADMIN`, `OPERATOR` | Export sanitized case evidence and audit the export. |
| `GET` | `/reports/audit?format=JSON\|CSV` | `ADMIN` | Export a sanitized audit report. |
| `GET` | `/reports/metrics?format=JSON\|CSV` | `ADMIN`, `OPERATOR` | Export computed metrics. |
| `GET` | `/settings/security-policy` | `ADMIN` | Read the separation-of-duties policy. |
| `PUT` | `/settings/security-policy` | `ADMIN` | Change the audited self-approval policy. |

All playbook steps are restricted to the predefined action registry. The API does not execute user-provided code, shell commands, unrestricted expressions, or real-world containment.
