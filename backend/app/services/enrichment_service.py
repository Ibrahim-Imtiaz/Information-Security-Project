from sqlalchemy.orm import Session

from app.core.exceptions import AppError, NotFoundError
from app.models.entities import CaseTimelineEvent, EnrichmentResult, User
from app.models.enums import AuditOutcome
from app.repositories.alert_repo import CaseRepository
from app.repositories.playbook_repo import EnrichmentRepository, TimelineRepository
from app.schemas.enrichment import EnrichmentRequest
from app.security_engine.mock_enrichment import MockEnrichmentEngine, SimulatedEnrichmentFailure
from app.services.audit_service import AuditService
from app.utils.sanitization import correlation_id_ctx


class EnrichmentService:
    def __init__(self, db: Session) -> None:
        self.db = db
        self.cases = CaseRepository(db)
        self.repo = EnrichmentRepository(db)
        self.timeline = TimelineRepository(db)
        self.engine = MockEnrichmentEngine(db)
        self.audit = AuditService(db)

    def run_lookup(self, payload: EnrichmentRequest, actor: User) -> EnrichmentResult:
        case = self.cases.get_by_id(payload.case_id)
        if case is None or case.alert is None:
            raise NotFoundError(code="CASE_NOT_FOUND", message="Case not found.")

        try:
            if payload.tool_name == "ip_reputation":
                res = self.engine.check_ip_reputation(payload.indicator_value, allow_simulated_failure=True)
            elif payload.tool_name == "domain_reputation":
                res = self.engine.check_domain_reputation(payload.indicator_value)
            elif payload.tool_name == "malware_hash":
                res = self.engine.check_malware_hash(payload.indicator_value)
            elif payload.tool_name == "related_event_correlation":
                res = self.engine.correlate_related_events(
                    alert_id=case.alert.id,
                    indicator_value=payload.indicator_value,
                    alert_type=case.alert.alert_type,
                )
            else:
                raise AppError(code="UNSUPPORTED_TOOL", message="Unsupported mock enrichment tool.", status_code=400)
        except SimulatedEnrichmentFailure as exc:
            raise AppError(code="SIMULATED_ENRICHMENT_FAILURE", message=str(exc), status_code=502)

        record = EnrichmentResult(
            case_id=case.id,
            tool_name=payload.tool_name,
            result=res,
            evidence=res.get("evidence", {}),
        )
        self.repo.create(record)

        actor_label = f"user:{actor.id}:{actor.username}"
        self.timeline.append(
            CaseTimelineEvent(
                case_id=case.id,
                event_name="ENRICHMENT_COMPLETED",
                actor=actor_label,
                status=str(res.get("result", "COMPLETED")),
                explanation=str(res.get("explanation", "Mock enrichment completed.")),
                evidence={"tool_name": payload.tool_name, "indicator": payload.indicator_value},
                correlation_id=correlation_id_ctx.get() or "system",
            )
        )
        self.audit.record(
            actor=actor_label,
            actor_role=actor.role.value,
            action="MOCK_ENRICHMENT_EXECUTED",
            resource_type="enrichment_result",
            resource_id=record.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"case_id": case.id, "tool_name": payload.tool_name, "result": res.get("result")},
        )
        self.db.commit()
        self.db.refresh(record)
        return record
