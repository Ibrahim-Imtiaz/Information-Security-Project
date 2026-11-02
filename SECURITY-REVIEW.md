# IncidentFlow Security Review Summary

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | backend/app/core/config.py | 29 | Session cookie secure mode could remain disabled outside HTTPS deployment | 9/10 |
| 2 | 🟡 MEDIUM | backend/app/services/report_service.py | 141-154 | CSV exports could permit spreadsheet formula injection | 8/10 |

## Fixes Implemented

1. Production startup now rejects `APP_ENV=production` with `COOKIE_SECURE=false`. Local development retains HTTP compatibility through `.env.example`.
2. Every case/audit/metrics CSV field is passed through a formula-prefix neutralizer before `csv.writer`.
3. Regression tests cover formula neutralization and production insecure-cookie rejection.

## Residual Risks

- Local development is intentionally allowed over HTTP and the secure-cookie setting must be reviewed when deploying outside a trusted local workstation.
- SQLite is a local demonstration store, not a distributed audit or high-availability database.
- This review did not certify the system as production-ready or penetration-tested.
