# IncidentFlow Test Plan

## Backend Unit and Integration Coverage

- Alert normalization, Pydantic validation, rule/risk decisions, evidence explanations
- Playbook validation, versioning, matching, retries, execution state
- Approval scoping, self-approval policy, denial, containment, rollback
- Mock enrichment fixture handling
- Metrics formulas and zero-denominator behavior
- Idempotency, replay, CSRF, RBAC, audit immutability/redaction
- Spreadsheet CSV formula neutralization and production cookie configuration

## Evaluation Scenarios

T1 phishing, T2 brute force, T3 malware hash, T4 false positive, T5 failed step, T6 approval denial, T7 retry behavior, T8 idempotency.

The reproducible runner is `backend/scripts/evaluate_part3.py`; it creates a temporary SQLite database and writes `docs/evaluation_results.json`.

## Frontend Coverage

- Unauthenticated login screen
- Authenticated navigation and module rendering
- Alert submission
- Loading/empty/error behavior depends on mocked API responses

Frontend tests do not fabricate security or operational data; API mocks represent controlled UI state.
