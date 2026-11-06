import time
from typing import Any

from sqlalchemy.orm import Session

from app.core.exceptions import AppError, NotFoundError
from app.core.security import utc_now
from app.models.entities import (
    ApprovalRequest,
    Case,
    CaseTimelineEvent,
    EnrichmentResult,
    Execution,
    ExecutionStep,
    Playbook,
    User,
)
from app.models.enums import (
    AlertProcessingStatus,
    AlertSeverity,
    ApprovalStatus,
    AuditOutcome,
    CaseStatus,
    ExecutionStatus,
    PlaybookFailureBehavior,
    StepStatus,
)
from app.repositories.alert_repo import AlertRepository, CaseRepository
from app.repositories.playbook_repo import (
    ApprovalRepository,
    EnrichmentRepository,
    ExecutionRepository,
    PlaybookRepository,
    TimelineRepository,
)
from app.schemas.playbook import ALLOWED_STEP_TYPES, PlaybookConfig, PlaybookValidationResult
from app.security_engine.alert_analyzer import AlertAnalyzer
from app.security_engine.containment_simulator import ContainmentSimulator
from app.security_engine.indicator_extractor import extract_indicators
from app.security_engine.mock_enrichment import MockEnrichmentEngine, SimulatedEnrichmentFailure
from app.services.audit_service import AuditService
from app.utils.sanitization import correlation_id_ctx

_SEV_RANK = {
    AlertSeverity.LOW: 1,
    AlertSeverity.MEDIUM: 2,
    AlertSeverity.HIGH: 3,
    AlertSeverity.CRITICAL: 4,
}


def validate_playbook_configuration(config_dict: dict[str, Any]) -> PlaybookValidationResult:
    """Validate playbook config structure and ensure only allowlisted step types are present."""
    errors: list[str] = []
    warnings: list[str] = []
    try:
        parsed = PlaybookConfig.model_validate(config_dict)
    except Exception as exc:
        return PlaybookValidationResult(valid=False, errors=[str(exc)], warnings=[])

    enabled_steps = [s for s in parsed.steps if s.enabled]
    if not enabled_steps:
        errors.append("Playbook must have at least one enabled step.")

    for idx, step in enumerate(parsed.steps, start=1):
        if step.step_type not in ALLOWED_STEP_TYPES:
            errors.append(f"Step {idx} ({step.name}) uses unsupported action '{step.step_type}'.")
        if step.step_type == "request_human_approval":
            action = step.parameters.get("action")
            if action not in ("simulate_ip_block", "simulate_account_suspension"):
                errors.append(
                    f"Step {idx} ({step.name}) must name an allowlisted containment action in parameters.action."
                )
            elif not any(
                later.enabled and later.step_type == action
                for later in parsed.steps[idx:]
            ):
                errors.append(
                    f"Step {idx} ({step.name}) has no later enabled step for the requested action '{action}'."
                )
        if step.step_type in ("simulate_ip_block", "simulate_account_suspension") and not step.requires_approval:
            warnings.append(
                f"Step {idx} ({step.name}) is a high-impact containment action without explicit `requires_approval=true`; runtime approval gate will still enforce safety if configured."
            )

    return PlaybookValidationResult(valid=len(errors) == 0, errors=errors, warnings=warnings)


class PlaybookExecutor:
    """
    E. Playbook Executor: Runs allowlisted declarative playbook steps, persists
    step-level state and case timeline events, handles retries/failures, and pauses
    at human approval gates.
    """

    def __init__(self, db: Session) -> None:
        self.db = db
        self.playbooks = PlaybookRepository(db)
        self.executions = ExecutionRepository(db)
        self.cases = CaseRepository(db)
        self.alerts = AlertRepository(db)
        self.approvals = ApprovalRepository(db)
        self.enrichments = EnrichmentRepository(db)
        self.timeline = TimelineRepository(db)
        self.audit = AuditService(db)
        self.analyzer = AlertAnalyzer(db)
        self.enrichment_engine = MockEnrichmentEngine(db)
        self.containment = ContainmentSimulator(db)

    def select_playbook_for_case(self, case: Case) -> Playbook | None:
        alert = case.alert
        if alert is None:
            return None
        enabled_list = self.playbooks.list_playbooks(enabled_only=True)
        # Keep latest version per playbook name
        latest_by_name: dict[str, Playbook] = {}
        for pb in enabled_list:
            if pb.name not in latest_by_name or pb.version > latest_by_name[pb.name].version:
                latest_by_name[pb.name] = pb

        alert_type = alert.alert_type.lower()
        sev_rank = _SEV_RANK[alert.severity]

        # Exact alert_type match first, then wildcard/fallback
        for pb in latest_by_name.values():
            cfg = pb.configuration or {}
            triggers = [t.lower() for t in cfg.get("trigger_alert_types", [])]
            min_sev = AlertSeverity(cfg.get("min_severity", "LOW"))
            if alert_type in triggers and sev_rank >= _SEV_RANK[min_sev]:
                return pb

        for pb in latest_by_name.values():
            cfg = pb.configuration or {}
            triggers = [t.lower() for t in cfg.get("trigger_alert_types", [])]
            min_sev = AlertSeverity(cfg.get("min_severity", "LOW"))
            if ("*" in triggers or not triggers) and sev_rank >= _SEV_RANK[min_sev]:
                return pb
        return None

    def start_execution(
        self,
        *,
        playbook: Playbook,
        case: Case,
        actor: User,
        is_benchmark_run: bool = False,
    ) -> Execution:
        active = self.executions.list_executions(case_id=case.id, limit=100)
        if any(
            item.execution_status
            in (ExecutionStatus.PENDING, ExecutionStatus.RUNNING, ExecutionStatus.WAITING_APPROVAL)
            for item in active
        ):
            raise AppError(
                code="EXECUTION_ALREADY_ACTIVE",
                message="This case already has an active playbook execution.",
                status_code=409,
            )
        if not playbook.enabled:
            raise AppError(
                code="PLAYBOOK_DISABLED",
                message="Cannot execute a disabled playbook.",
                status_code=400,
            )

        validation = validate_playbook_configuration(playbook.configuration)
        if not validation.valid:
            raise AppError(
                code="INVALID_PLAYBOOK_CONFIG",
                message="; ".join(validation.errors),
                status_code=400,
            )

        config = PlaybookConfig.model_validate(playbook.configuration)
        now = utc_now()
        corr_id = correlation_id_ctx.get() or "system"
        actor_label = f"user:{actor.id}:{actor.username}"

        execution = Execution(
            case_id=case.id,
            playbook_id=playbook.id,
            playbook_version=playbook.version,
            execution_status=ExecutionStatus.RUNNING,
            current_step=None,
            retry_count=0,
            max_retries=config.max_retries,
            retry_metadata={"approval_granted": False, "events": []},
            triggered_by_id=actor.id,
            is_benchmark_run=is_benchmark_run,
            started_at=now,
        )
        self.executions.create(execution)

        for idx, step_cfg in enumerate(config.steps, start=1):
            step = ExecutionStep(
                execution_id=execution.id,
                step_order=idx,
                step_name=step_cfg.name,
                step_type=step_cfg.step_type,
                input_summary={
                    "parameters": step_cfg.parameters,
                    "requires_approval": step_cfg.requires_approval,
                    "failure_behavior": step_cfg.failure_behavior.value,
                    "max_retries": step_cfg.max_retries,
                    "enabled": step_cfg.enabled,
                },
                status=StepStatus.PENDING if step_cfg.enabled else StepStatus.SKIPPED,
                explanation=None if step_cfg.enabled else "Step disabled in playbook configuration.",
            )
            self.executions.create_step(step)

        case.case_status = CaseStatus.INVESTIGATING
        self.timeline.append(
            CaseTimelineEvent(
                case_id=case.id,
                execution_id=execution.id,
                event_name="PLAYBOOK_STARTED",
                actor=actor_label,
                status="RUNNING",
                explanation=f"Started playbook '{playbook.name}' v{playbook.version}.",
                evidence={"playbook_id": playbook.id, "playbook_version": playbook.version},
                correlation_id=corr_id,
            )
        )
        self.audit.record(
            actor=actor_label,
            actor_role=actor.role.value,
            action="PLAYBOOK_EXECUTION_STARTED",
            resource_type="execution",
            resource_id=execution.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"playbook_name": playbook.name, "version": playbook.version, "case_id": case.id},
        )
        self.db.flush()

        self._run_steps(execution=execution, case=case, actor=actor)
        self.db.commit()
        return self.executions.get_by_id(execution.id) or execution

    def resume_after_approval(
        self,
        *,
        approval: ApprovalRequest,
        decider: User,
        approved: bool,
        reason: str,
    ) -> Execution:
        execution = self.executions.get_by_id(approval.execution_id)
        if execution is None:
            raise NotFoundError(code="EXECUTION_NOT_FOUND", message="Associated execution not found.")
        case = self.cases.get_by_id(execution.case_id)
        if case is None:
            raise NotFoundError(code="CASE_NOT_FOUND", message="Associated case not found.")

        corr_id = correlation_id_ctx.get() or "system"
        decider_label = f"user:{decider.id}:{decider.username}"
        target_step = next((s for s in execution.steps if s.id == approval.step_id), None)

        if approved:
            meta = dict(execution.retry_metadata or {})
            meta["approved_step_id"] = target_step.id if target_step is not None else None
            meta["approved_by"] = decider.username
            execution.retry_metadata = meta
            execution.execution_status = ExecutionStatus.RUNNING
            case.case_status = CaseStatus.INVESTIGATING

            self.timeline.append(
                CaseTimelineEvent(
                    case_id=case.id,
                    execution_id=execution.id,
                    event_name="APPROVAL_GRANTED",
                    actor=decider_label,
                    status="APPROVED",
                    explanation=f"Approved action '{approval.requested_action}' for target '{approval.target}'. Reason: {reason}",
                    evidence={"approval_id": approval.id, "requested_action": approval.requested_action},
                    correlation_id=corr_id,
                )
            )

            if target_step is not None:
                for step in execution.steps:
                    if (
                        step.step_type == "request_human_approval"
                        and step.status == StepStatus.WAITING_APPROVAL
                        and step.step_order < target_step.step_order
                    ):
                        step.status = StepStatus.COMPLETED
                        step.output_summary = {
                            "approved": True,
                            "decided_by": decider.username,
                            "reason": reason,
                            "protected_step_id": target_step.id,
                        }
                        step.explanation = f"Human approval granted by {decider.username}."
                        step.ended_at = utc_now()
                start_order = target_step.step_order
            else:
                start_order = 1

            self._run_steps(execution=execution, case=case, actor=decider, start_from_order=start_order)
        else:
            # Denial applies only to the action referenced by this approval request.
            if target_step is not None:
                target_step.status = StepStatus.SKIPPED
                target_step.output_summary = {"approved": False, "denied_by": decider.username, "reason": reason}
                target_step.explanation = f"Action denied by {decider.username}: {reason}"
                target_step.ended_at = utc_now()

            for step in execution.steps:
                if (
                    step.step_type == "request_human_approval"
                    and step.status == StepStatus.WAITING_APPROVAL
                    and target_step is not None
                    and step.step_order < target_step.step_order
                ):
                    step.status = StepStatus.SKIPPED
                    step.output_summary = {
                        "blocked_by_denial": True,
                        "reason": reason,
                        "protected_step_id": target_step.id,
                    }
                    step.explanation = f"Human approval denied by {decider.username}: {reason}"
                    step.ended_at = utc_now()

            blocked_action = approval.requested_action
            self.containment.record_blocked_by_denial(
                execution_id=execution.id,
                case_id=case.id,
                step_id=target_step.id if target_step else None,
                action_type=blocked_action,
                target=approval.target or "unspecified",
                reason=reason,
            )

            self.timeline.append(
                CaseTimelineEvent(
                    case_id=case.id,
                    execution_id=execution.id,
                    event_name="APPROVAL_DENIED",
                    actor=decider_label,
                    status="DENIED",
                    explanation=f"Denied action '{approval.requested_action}' on '{approval.target}'. Reason: {reason}",
                    evidence={"approval_id": approval.id, "blocked_action": blocked_action},
                    correlation_id=corr_id,
                )
            )

            # Execute non-containment trailing summary steps if any remain
            case.decision = f"{case.decision or 'ESCALATED'}_CONTAINMENT_DENIED"
            case.case_status = CaseStatus.OPEN
            execution.execution_status = ExecutionStatus.RUNNING
            start_order = (target_step.step_order + 1) if target_step else 1
            self._run_steps(execution=execution, case=case, actor=decider, start_from_order=start_order)

        self.db.commit()
        return self.executions.get_by_id(execution.id) or execution

    def _run_steps(
        self,
        *,
        execution: Execution,
        case: Case,
        actor: User,
        start_from_order: int = 1,
    ) -> None:
        alert = case.alert
        if alert is None:
            raise NotFoundError(code="ALERT_NOT_FOUND", message="Case alert missing.")

        corr_id = correlation_id_ctx.get() or "system"
        t0 = time.perf_counter()
        meta = dict(execution.retry_metadata or {})
        approved_step_id = meta.get("approved_step_id")
        extracted = extract_indicators(alert.normalized_payload)

        for step in execution.steps:
            if step.step_order < start_from_order:
                continue
            if step.status == StepStatus.SKIPPED or step.status == StepStatus.COMPLETED:
                continue

            cfg_in = step.input_summary or {}
            requires_approval = bool(cfg_in.get("requires_approval", False))
            is_containment = step.step_type in ("simulate_ip_block", "simulate_account_suspension")

            # Check approval gate before executing protected step
            if step.step_type == "request_human_approval":
                params = cfg_in.get("parameters", {})
                requested_action = params.get("action")
                protected_step = next(
                    (
                        candidate
                        for candidate in execution.steps
                        if candidate.step_order > step.step_order
                        and candidate.step_type == requested_action
                        and candidate.status == StepStatus.PENDING
                    ),
                    None,
                )
                if protected_step is None:
                    raise AppError(
                        code="APPROVAL_ACTION_NOT_FOUND",
                        message="The approval step does not reference a later pending containment action.",
                        status_code=400,
                    )
                target = self._resolve_target(
                    protected_step.step_type,
                    protected_step.input_summary.get("parameters", {}) if protected_step.input_summary else {},
                    extracted,
                )
            elif (requires_approval or is_containment) and step.id != approved_step_id:
                protected_step = step
                target = self._resolve_target(step.step_type, cfg_in.get("parameters", {}), extracted)
                requested_action = step.step_type
            else:
                protected_step = None

            if step.step_type == "request_human_approval" or protected_step is not None:
                step.status = StepStatus.WAITING_APPROVAL
                step.started_at = step.started_at or utc_now()
                step.explanation = f"Paused at human approval gate for '{requested_action}' on '{target}'."
                execution.current_step = step.step_name
                execution.execution_status = ExecutionStatus.WAITING_APPROVAL
                case.case_status = CaseStatus.PENDING_APPROVAL

                req_user_id = execution.triggered_by_id or actor.id
                approval = ApprovalRequest(
                    execution_id=execution.id,
                    step_id=protected_step.id,
                    requested_action=requested_action,
                    target=target,
                    action_parameters=cfg_in.get("parameters", {}),
                    requested_by_id=req_user_id,
                    status=ApprovalStatus.PENDING,
                    reason=f"Playbook '{execution.playbook.name}' v{execution.playbook_version} requires approval for {requested_action} on {target}.",
                )
                self.approvals.create(approval)

                self.timeline.append(
                    CaseTimelineEvent(
                        case_id=case.id,
                        execution_id=execution.id,
                        event_name="APPROVAL_REQUESTED",
                        actor="security_engine.playbook_executor",
                        status="PENDING_APPROVAL",
                        explanation=f"Paused execution at step '{step.step_name}'. Approval requested for {requested_action} on '{target}'.",
                        evidence={
                            "approval_id": approval.id,
                            "approval_step_name": step.step_name,
                            "protected_step_id": protected_step.id,
                            "target": target,
                        },
                        correlation_id=corr_id,
                    )
                )
                self.audit.record(
                    actor=f"user:{actor.id}:{actor.username}",
                    actor_role=actor.role.value,
                    action="APPROVAL_REQUESTED",
                    resource_type="approval_request",
                    resource_id=approval.id,
                    outcome=AuditOutcome.SUCCESS,
                    metadata={"execution_id": execution.id, "requested_action": requested_action, "target": target},
                )
                return

            if step.id == approved_step_id:
                meta.pop("approved_step_id", None)
                execution.retry_metadata = meta
                approved_step_id = None

            # Execute step with retry handling
            max_step_retries = int(cfg_in.get("max_retries", 0))
            failure_behavior = PlaybookFailureBehavior(cfg_in.get("failure_behavior", "ABORT"))
            execution.current_step = step.step_name
            step.status = StepStatus.RUNNING
            step.started_at = utc_now()

            succeeded = False
            last_error = ""
            attempts = 0

            while attempts <= max_step_retries:
                attempts += 1
                try:
                    output, explanation, event_name = self._execute_single_step(
                        step=step,
                        case=case,
                        execution=execution,
                        extracted=extracted,
                        actor=actor,
                    )
                    step.output_summary = output
                    step.explanation = explanation
                    step.status = StepStatus.COMPLETED
                    step.ended_at = utc_now()
                    self.timeline.append(
                        CaseTimelineEvent(
                            case_id=case.id,
                            execution_id=execution.id,
                            event_name=event_name,
                            actor="security_engine.playbook_executor",
                            status="COMPLETED",
                            explanation=explanation,
                            evidence={"step_name": step.step_name, "step_type": step.step_type, "output": output},
                            correlation_id=corr_id,
                        )
                    )
                    succeeded = True
                    break
                except SimulatedEnrichmentFailure as exc:
                    last_error = str(exc)
                    if attempts <= max_step_retries:
                        execution.retry_count += 1
                        self.timeline.append(
                            CaseTimelineEvent(
                                case_id=case.id,
                                execution_id=execution.id,
                                event_name="RETRY_PERFORMED",
                                actor="security_engine.playbook_executor",
                                status="RETRYING",
                                explanation=f"Step '{step.step_name}' transient failure (attempt {attempts}/{max_step_retries + 1}): {last_error}. Retrying.",
                                evidence={"step_name": step.step_name, "attempt": attempts},
                                correlation_id=corr_id,
                            )
                        )
                except Exception as exc:
                    last_error = str(exc)
                    break

            if not succeeded:
                step.status = StepStatus.FAILED
                step.ended_at = utc_now()
                step.output_summary = {"error": last_error, "attempts": attempts}
                step.explanation = f"Step failed after {attempts} attempt(s): {last_error}"

                self.timeline.append(
                    CaseTimelineEvent(
                        case_id=case.id,
                        execution_id=execution.id,
                        event_name="STEP_FAILED",
                        actor="security_engine.playbook_executor",
                        status="FAILED",
                        explanation=step.explanation,
                        evidence={"step_name": step.step_name, "failure_behavior": failure_behavior.value},
                        correlation_id=corr_id,
                    )
                )
                self.audit.record(
                    actor="security_engine.playbook_executor",
                    actor_role="SYSTEM",
                    action="PLAYBOOK_STEP_FAILED",
                    resource_type="execution_step",
                    resource_id=step.id,
                    outcome=AuditOutcome.FAILURE,
                    metadata={"execution_id": execution.id, "step_name": step.step_name, "error": last_error},
                )
                if failure_behavior != PlaybookFailureBehavior.CONTINUE:
                    execution.execution_status = ExecutionStatus.FAILED
                    execution.ended_at = utc_now()
                    execution.duration_ms = round((execution.duration_ms or 0.0) + (time.perf_counter() - t0) * 1000.0, 3)
                    alert.processing_status = AlertProcessingStatus.FAILED
                    return

        # All steps finished
        execution.execution_status = ExecutionStatus.COMPLETED
        execution.ended_at = utc_now()
        execution.duration_ms = round((execution.duration_ms or 0.0) + (time.perf_counter() - t0) * 1000.0, 3)
        alert.processing_status = AlertProcessingStatus.PROCESSED

        if case.case_status == CaseStatus.INVESTIGATING:
            if case.decision in ("FALSE_POSITIVE", "BENIGN_ARTIFACT"):
                case.case_status = CaseStatus.FALSE_POSITIVE
            else:
                case.case_status = CaseStatus.CLOSED

        self.timeline.append(
            CaseTimelineEvent(
                case_id=case.id,
                execution_id=execution.id,
                event_name="FINAL_DECISION_RECORDED",
                actor="security_engine.playbook_executor",
                status=case.case_status.value,
                explanation=f"Playbook finished. Case status: {case.case_status.value}. Decision: {case.decision}.",
                evidence={"execution_id": execution.id, "duration_ms": execution.duration_ms},
                correlation_id=corr_id,
            )
        )

    def _resolve_target(self, step_type: str, params: dict[str, Any], extracted) -> str:
        if isinstance(params.get("target"), str) and params["target"].strip():
            return params["target"].strip()
        if step_type == "simulate_ip_block":
            return extracted.ips[0] if extracted.ips else "198.51.100.44"
        if step_type == "simulate_account_suspension":
            return extracted.usernames[0] if extracted.usernames else (extracted.emails[0] if extracted.emails else "unknown_account")
        return extracted.ips[0] if extracted.ips else (extracted.usernames[0] if extracted.usernames else (extracted.hostnames[0] if extracted.hostnames else "simulated_target"))

    def _execute_single_step(
        self,
        *,
        step: ExecutionStep,
        case: Case,
        execution: Execution,
        extracted,
        actor: User,
    ) -> tuple[dict[str, Any], str, str]:
        alert = case.alert
        assert alert is not None
        params = (step.input_summary or {}).get("parameters", {})

        if step.step_type == "analyze_alert":
            analysis = self.analyzer.analyze(
                alert=alert,
                case=case,
                is_benchmark_run=execution.is_benchmark_run,
            )
            alert.processing_status = AlertProcessingStatus.TRIAGED
            return (
                {
                    "rule_name": analysis.rule_result.rule_name,
                    "rule_version": analysis.rule_result.rule_version,
                    "classification": analysis.rule_result.classification,
                    "severity": analysis.final_severity.value,
                    "confidence": analysis.confidence_score,
                    "recommended_action": analysis.rule_result.recommended_action,
                    "decision_latency_ms": analysis.decision_record.decision_latency_ms,
                },
                f"Analyzed alert under {analysis.rule_result.rule_name}: {analysis.reasoning_text}",
                "ANALYSIS_COMPLETED",
            )

        if step.step_type == "extract_indicators":
            ind_dict = extracted.to_dict()
            return (
                ind_dict,
                f"Extracted IOCs: {len(extracted.ips)} IP(s), {len(extracted.domains)} domain(s), {len(extracted.hashes)} hash(es), {len(extracted.usernames)} username(s).",
                "STEP_EXECUTED",
            )

        if step.step_type == "check_ip_reputation":
            target_ip = params.get("ip") or (extracted.ips[0] if extracted.ips else None)
            if not target_ip:
                return (
                    {"skipped": True, "reason": "No IP indicator present"},
                    "No IP indicator available for mock IP reputation check.",
                    "ENRICHMENT_COMPLETED",
                )
            res = self.enrichment_engine.check_ip_reputation(target_ip, allow_simulated_failure=True)
            self.enrichments.create(
                EnrichmentResult(
                    case_id=case.id,
                    tool_name="ip_reputation",
                    result=res,
                    evidence=res["evidence"],
                )
            )
            return res, res["explanation"], "ENRICHMENT_COMPLETED"

        if step.step_type == "check_domain_reputation":
            target_domain = params.get("domain") or (extracted.domains[0] if extracted.domains else None)
            if not target_domain:
                return (
                    {"skipped": True, "reason": "No domain indicator present"},
                    "No domain indicator available for mock domain reputation check.",
                    "ENRICHMENT_COMPLETED",
                )
            res = self.enrichment_engine.check_domain_reputation(target_domain)
            self.enrichments.create(
                EnrichmentResult(
                    case_id=case.id,
                    tool_name="domain_reputation",
                    result=res,
                    evidence=res["evidence"],
                )
            )
            return res, res["explanation"], "ENRICHMENT_COMPLETED"

        if step.step_type == "check_malware_hash":
            target_hash = params.get("file_hash") or (extracted.hashes[0] if extracted.hashes else None)
            if not target_hash:
                return (
                    {"skipped": True, "reason": "No file hash indicator present"},
                    "No hash indicator available for mock malware hash lookup.",
                    "ENRICHMENT_COMPLETED",
                )
            res = self.enrichment_engine.check_malware_hash(target_hash)
            self.enrichments.create(
                EnrichmentResult(
                    case_id=case.id,
                    tool_name="malware_hash",
                    result=res,
                    evidence=res["evidence"],
                )
            )
            return res, res["explanation"], "ENRICHMENT_COMPLETED"

        if step.step_type == "correlate_related_events":
            indicator = (
                extracted.ips[0]
                if extracted.ips
                else (extracted.usernames[0] if extracted.usernames else alert.alert_type)
            )
            res = self.enrichment_engine.correlate_related_events(
                alert_id=alert.id,
                indicator_value=indicator,
                alert_type=alert.alert_type,
            )
            self.enrichments.create(
                EnrichmentResult(
                    case_id=case.id,
                    tool_name="related_event_correlation",
                    result=res,
                    evidence=res["evidence"],
                )
            )
            return res, res["explanation"], "ENRICHMENT_COMPLETED"

        if step.step_type in ("simulate_ip_block", "simulate_account_suspension"):
            target = self._resolve_target(step.step_type, params, extracted)
            action = self.containment.execute_simulated_action(
                execution_id=execution.id,
                case_id=case.id,
                step_id=step.id,
                action_type=step.step_type,
                target=target,
            )
            case.case_status = CaseStatus.CONTAINED
            self.audit.record(
                actor=f"user:{actor.id}:{actor.username}",
                actor_role=actor.role.value,
                action="SIMULATED_CONTAINMENT_EXECUTED",
                resource_type="containment_action",
                resource_id=action.id,
                outcome=AuditOutcome.SUCCESS,
                metadata={"action_type": step.step_type, "target": target, "case_id": case.id},
            )
            return (
                {
                    "action_id": action.id,
                    "action_type": action.action_type,
                    "target": target,
                    "reversible": action.reversible,
                    "new_state": action.new_state,
                },
                f"Executed simulated containment '{step.step_type}' on '{target}' (reversible).",
                "SIMULATED_CONTAINMENT_COMPLETED",
            )

        if step.step_type == "generate_investigation_summary":
            summary = {
                "case_id": case.id,
                "decision": case.decision,
                "severity": case.risk_severity.value,
                "explanation": case.explanation,
                "enrichment_count": len(self.enrichments.list_for_case(case.id)),
            }
            return (
                summary,
                f"Generated investigation summary: decision={case.decision}, severity={case.risk_severity.value}.",
                "STEP_EXECUTED",
            )

        raise AppError(
            code="UNSUPPORTED_STEP_TYPE",
            message=f"Action '{step.step_type}' is not in the allowlisted playbook action registry.",
            status_code=400,
        )
