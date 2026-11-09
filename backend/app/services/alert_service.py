from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError
from app.models.entities import Alert, Case, CaseTimelineEvent, IdempotencyRecord, User
from app.models.enums import (
    AlertProcessingStatus,
    AuditOutcome,
    CaseStatus,
    IdempotencyStatus,
)
from app.repositories.alert_repo import AlertRepository, CaseRepository, IdempotencyRepository
from app.repositories.playbook_repo import TimelineRepository
from app.schemas.alert import AlertOut, AlertSubmitRequest, AlertSubmitResponse, CaseOut
from app.security_engine.alert_analyzer import AlertAnalyzer
from app.security_engine.normalizer import compute_request_fingerprint, normalize_alert
from app.security_engine.playbook_executor import PlaybookExecutor
from app.services.audit_service import AuditService
from app.utils.sanitization import correlation_id_ctx, sanitize_metadata


class AlertService:
    def __init__(self, db: Session) -> None:
        self.db = db
        self.alerts = AlertRepository(db)
        self.cases = CaseRepository(db)
        self.idempotency = IdempotencyRepository(db)
        self.timeline = TimelineRepository(db)
        self.audit = AuditService(db)

    def submit_alert(
        self,
        payload: AlertSubmitRequest,
        actor: User,
        idempotency_header: str | None = None,
        *,
        is_benchmark_run: bool = False,
    ) -> AlertSubmitResponse:
        idem_key = (idempotency_header or payload.external_event_id).strip()
        fingerprint = compute_request_fingerprint(payload)
        corr_id = correlation_id_ctx.get() or "system"
        actor_label = f"user:{actor.id}:{actor.username}"

        existing_idem = self.idempotency.get_by_key(idem_key)
        if existing_idem is not None:
            if existing_idem.request_fingerprint != fingerprint:
                self.audit.record(
                    actor=actor_label,
                    actor_role=actor.role.value,
                    action="ALERT_SUBMIT_CONFLICT",
                    resource_type="alert",
                    resource_id=None,
                    outcome=AuditOutcome.DENIED,
                    metadata={"idempotency_key": idem_key, "reason": "fingerprint_mismatch"},
                )
                self.db.commit()
                raise ConflictError(
                    code="IDEMPOTENCY_CONFLICT",
                    message="An alert with this event/idempotency key already exists with a different payload.",
                )

            existing_alert = self.alerts.get_by_external_event_id(payload.external_event_id)
            if existing_alert is not None:
                existing_case = self.cases.get_by_alert_id(existing_alert.id)
                if existing_case is not None:
                    self.audit.record(
                        actor=actor_label,
                        actor_role=actor.role.value,
                        action="ALERT_IDEMPOTENT_REPLAY",
                        resource_type="alert",
                        resource_id=existing_alert.id,
                        outcome=AuditOutcome.SUCCESS,
                        metadata={"idempotency_key": idem_key, "case_id": existing_case.id},
                    )
                    self.db.commit()
                    return AlertSubmitResponse(
                        alert=AlertOut.model_validate(existing_alert),
                        case=CaseOut.model_validate(existing_case),
                        idempotent_replay=True,
                        validation_status="ACCEPTED",
                        execution_id=(
                            existing_idem.associated_result.get("execution_id")
                            if existing_idem.associated_result
                            else None
                        ),
                        message="Idempotent replay detected; returning existing alert and case without re-executing.",
                    )

        # Reject colliding external_event_id even if header key differed
        if self.alerts.get_by_external_event_id(payload.external_event_id) is not None:
            raise ConflictError(
                code="DUPLICATE_EXTERNAL_EVENT_ID",
                message="An alert with this external_event_id already exists.",
            )

        normalized = normalize_alert(payload)
        sanitized_meta = sanitize_metadata(payload.metadata) if payload.metadata else None

        alert = Alert(
            external_event_id=normalized.external_event_id,
            source=normalized.source,
            alert_type=normalized.alert_type,
            severity=normalized.severity,
            normalized_payload=normalized.model_dump(mode="json"),
            processing_status=AlertProcessingStatus.VALIDATED,
            submitted_by_id=actor.id,
            metadata_json=sanitized_meta if isinstance(sanitized_meta, dict) else None,
            ground_truth=payload.ground_truth if is_benchmark_run else None,
        )
        self.alerts.create(alert)

        case = Case(
            alert_id=alert.id,
            case_status=CaseStatus.OPEN,
            risk_severity=normalized.severity,
            decision="PENDING_ANALYSIS",
            explanation=(
                "Alert validated and normalized. Run Security Engine analysis or execute a playbook."
            ),
            assigned_to_id=actor.id,
        )
        self.cases.create(case)

        self.timeline.append(
            CaseTimelineEvent(
                case_id=case.id,
                event_name="ALERT_RECEIVED",
                actor=actor_label,
                status="RECEIVED",
                explanation=f"Alert '{alert.external_event_id}' received from source '{alert.source}'.",
                evidence={"alert_type": alert.alert_type, "declared_severity": alert.severity.value},
                correlation_id=corr_id,
            )
        )
        self.timeline.append(
            CaseTimelineEvent(
                case_id=case.id,
                event_name="INPUT_VALIDATED",
                actor="api.alert_webhook",
                status="VALIDATED",
                explanation="Payload passed strict Pydantic schema validation and canonical normalization.",
                evidence={"external_event_id": alert.external_event_id},
                correlation_id=corr_id,
            )
        )

        idem_record = IdempotencyRecord(
            idempotency_key=idem_key,
            request_fingerprint=fingerprint,
            associated_result={"alert_id": alert.id, "case_id": case.id},
            processing_status=IdempotencyStatus.COMPLETED,
        )
        self.idempotency.create(idem_record)

        self.audit.record(
            actor=actor_label,
            actor_role=actor.role.value,
            action="ALERT_SUBMITTED",
            resource_type="alert",
            resource_id=alert.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "external_event_id": alert.external_event_id,
                "source": alert.source,
                "alert_type": alert.alert_type,
                "severity": alert.severity.value,
            },
        )
        self.audit.record(
            actor=actor_label,
            actor_role=actor.role.value,
            action="CASE_CREATED",
            resource_type="case",
            resource_id=case.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"alert_id": alert.id, "case_status": case.case_status.value},
        )

        execution_id: str | None = None
        if payload.auto_execute:
            executor = PlaybookExecutor(self.db)
            matched_pb = executor.select_playbook_for_case(case)
            if matched_pb is not None:
                execution = executor.start_execution(
                    playbook=matched_pb,
                    case=case,
                    actor=actor,
                    is_benchmark_run=is_benchmark_run,
                )
                execution_id = execution.id
                idem_record.associated_result = {
                    "alert_id": alert.id,
                    "case_id": case.id,
                    "execution_id": execution.id,
                }
            else:
                analysis = AlertAnalyzer(self.db).analyze(
                    alert=alert,
                    case=case,
                    is_benchmark_run=is_benchmark_run,
                )
                alert.processing_status = AlertProcessingStatus.TRIAGED
                self.timeline.append(
                    CaseTimelineEvent(
                        case_id=case.id,
                        event_name="RULE_MATCHED",
                        actor="security_engine.alert_analyzer",
                        status=analysis.rule_result.classification,
                        explanation=analysis.reasoning_text,
                        evidence={
                            "rule_name": analysis.rule_result.rule_name,
                            "rule_version": analysis.rule_result.rule_version,
                        },
                        correlation_id=corr_id,
                    )
                )

        self.db.commit()
        self.db.refresh(alert)
        self.db.refresh(case)

        return AlertSubmitResponse(
            alert=AlertOut.model_validate(alert),
            case=CaseOut.model_validate(case),
            idempotent_replay=False,
            validation_status="ACCEPTED",
            execution_id=execution_id,
            message="Alert validated, stored, and initial case created.",
        )
