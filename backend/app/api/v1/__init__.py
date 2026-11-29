from fastapi import APIRouter

from app.api.v1 import (
    alerts,
    approvals,
    audit,
    auth,
    cases,
    enrichment,
    fixtures,
    health,
    metrics,
    playbooks,
    reports,
    rollback,
    settings,
    users,
)

api_router = APIRouter()
api_router.include_router(health.router, tags=["Health"])
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(users.router, prefix="/users", tags=["Users"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["Alerts"])
api_router.include_router(cases.router, prefix="/cases", tags=["Cases"])
api_router.include_router(playbooks.router, prefix="/playbooks", tags=["Playbooks"])
api_router.include_router(approvals.router, prefix="/approvals", tags=["Approvals"])
api_router.include_router(enrichment.router, prefix="/enrichment", tags=["Mock Enrichment"])
api_router.include_router(rollback.router, prefix="/rollback", tags=["Rollback"])
api_router.include_router(metrics.router, prefix="/metrics", tags=["Metrics"])
api_router.include_router(reports.router, prefix="/reports", tags=["Reports"])
api_router.include_router(settings.router, prefix="/settings", tags=["Settings"])
api_router.include_router(audit.router, prefix="/audit-events", tags=["Audit"])
api_router.include_router(fixtures.router, prefix="/fixtures", tags=["Fixtures"])
