from collections import defaultdict
from datetime import datetime
from typing import Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models.entities import (
    Alert,
    ApprovalRequest,
    Case,
    Execution,
    ExecutionStep,
    SecurityDecisionRecord,
    SimulatedContainmentAction,
)
from app.models.enums import (
    AlertSeverity,
    ApprovalStatus,
    CaseStatus,
    ExecutionStatus,
    RollbackStatus,
    StepStatus,
)
from app.schemas.metrics import (
    ClassificationMetricsBlock,
    ExecutionMetricsBlock,
    HistoricalMetricPoint,
    PerformanceMetricsOut,
)

_POSITIVE_CLASSIFICATIONS = {
    "PHISHING",
    "MALWARE_DETECTION",
    "BRUTE_FORCE",
    "UNAUTHORIZED_OR_SUSPICIOUS_ACCESS",
    "CUSTOM_SIMULATED_INCIDENT",
}


class MetricsCalculator:
    """
    J. Metrics Calculator: Computes real performance and classification metrics from
    persisted alerts, security decisions, executions, approvals, and rollbacks.
    Separates live application metrics from labeled test-fixture benchmark runs.
    """

    def __init__(self, db: Session) -> None:
        self.db = db

    def compute(
        self,
        *,
        date_from: Optional[datetime] = None,
        date_to: Optional[datetime] = None,
        alert_type: Optional[str] = None,
        playbook_id: Optional[str] = None,
    ) -> PerformanceMetricsOut:
        alerts_stmt = select(Alert)
        if date_from:
            alerts_stmt = alerts_stmt.where(Alert.created_at >= date_from)
        if date_to:
            alerts_stmt = alerts_stmt.where(Alert.created_at <= date_to)
        if alert_type:
            alerts_stmt = alerts_stmt.where(Alert.alert_type == alert_type.lower())
        if playbook_id:
            playbook_alert_ids = (
                select(Case.alert_id)
                .join(Execution, Execution.case_id == Case.id)
                .where(Execution.playbook_id == playbook_id)
            )
            alerts_stmt = alerts_stmt.where(Alert.id.in_(playbook_alert_ids))
        alerts = list(self.db.scalars(alerts_stmt).all())
        alert_ids = {a.id for a in alerts}

        cases_stmt = select(Case)
        if alert_type or date_from or date_to or playbook_id:
            cases_stmt = cases_stmt.where(Case.alert_id.in_(alert_ids) if alert_ids else False)
        cases = list(self.db.scalars(cases_stmt).all())
        case_ids = {c.id for c in cases}

        exec_stmt = select(Execution)
        if playbook_id:
            exec_stmt = exec_stmt.where(Execution.playbook_id == playbook_id)
        if alert_type or date_from or date_to:
            exec_stmt = exec_stmt.where(Execution.case_id.in_(case_ids) if case_ids else False)
        executions = list(self.db.scalars(exec_stmt).all())
        exec_ids = {e.id for e in executions}

        steps = list(
            self.db.scalars(
                select(ExecutionStep).where(ExecutionStep.execution_id.in_(exec_ids) if exec_ids else False)
            ).all()
        )
        approvals = list(
            self.db.scalars(
                select(ApprovalRequest).where(ApprovalRequest.execution_id.in_(exec_ids) if exec_ids else False)
            ).all()
        )
        containments = list(
            self.db.scalars(
                select(SimulatedContainmentAction).where(
                    SimulatedContainmentAction.execution_id.in_(exec_ids) if exec_ids else False
                )
            ).all()
        )
        decisions_stmt = select(SecurityDecisionRecord)
        if alert_type or date_from or date_to or playbook_id:
            decisions_stmt = decisions_stmt.where(
                SecurityDecisionRecord.case_id.in_(case_ids) if case_ids else False
            )
        decisions = list(self.db.scalars(decisions_stmt).all())

        live_decisions = [d for d in decisions if not d.is_benchmark_run]
        bench_decisions = [d for d in decisions if d.is_benchmark_run]

        live_execs = [e for e in executions if not e.is_benchmark_run]
        bench_execs = [e for e in executions if e.is_benchmark_run]

        live_exec_ids = {e.id for e in live_execs}
        bench_exec_ids = {e.id for e in bench_execs}

        live_exec_metrics = self._compute_execution_block(
            executions=live_execs,
            steps=[s for s in steps if s.execution_id in live_exec_ids],
            approvals=[a for a in approvals if a.execution_id in live_exec_ids],
            containments=[c for c in containments if c.execution_id in live_exec_ids],
            decisions=live_decisions,
        )
        bench_exec_metrics = self._compute_execution_block(
            executions=bench_execs,
            steps=[s for s in steps if s.execution_id in bench_exec_ids],
            approvals=[a for a in approvals if a.execution_id in bench_exec_ids],
            containments=[c for c in containments if c.execution_id in bench_exec_ids],
            decisions=bench_decisions,
        )

        live_class_metrics = self._compute_classification_block(
            decisions=live_decisions,
            total_alerts=len([a for a in alerts if not any(d.alert_id == a.id and d.is_benchmark_run for d in decisions)]),
        )
        bench_class_metrics = self._compute_classification_block(
            decisions=bench_decisions,
            total_alerts=len({d.alert_id for d in bench_decisions}),
        )

        # Historical daily buckets
        bucket_map: dict[str, dict[str, object]] = defaultdict(
            lambda: {"alerts": 0, "executions": 0, "completed": 0, "failed": 0, "latencies": []}
        )
        for a in alerts:
            day = a.created_at.strftime("%Y-%m-%d")
            bucket_map[day]["alerts"] = int(bucket_map[day]["alerts"]) + 1
        for ex in executions:
            if ex.started_at:
                day = ex.started_at.strftime("%Y-%m-%d")
                bucket_map[day]["executions"] = int(bucket_map[day]["executions"]) + 1
                if ex.execution_status == ExecutionStatus.COMPLETED:
                    bucket_map[day]["completed"] = int(bucket_map[day]["completed"]) + 1
                elif ex.execution_status == ExecutionStatus.FAILED:
                    bucket_map[day]["failed"] = int(bucket_map[day]["failed"]) + 1
        for d in decisions:
            day = d.created_at.strftime("%Y-%m-%d")
            lat_list = bucket_map[day]["latencies"]
            assert isinstance(lat_list, list)
            lat_list.append(d.decision_latency_ms)

        historical: list[HistoricalMetricPoint] = []
        for day in sorted(bucket_map.keys()):
            b = bucket_map[day]
            lats = b["latencies"]
            assert isinstance(lats, list)
            historical.append(
                HistoricalMetricPoint(
                    bucket=day,
                    alerts=int(b["alerts"]),
                    executions=int(b["executions"]),
                    completed=int(b["completed"]),
                    failed=int(b["failed"]),
                    avg_decision_latency_ms=round(sum(lats) / len(lats), 3) if lats else None,
                )
            )

        return PerformanceMetricsOut(
            total_alerts=len(alerts),
            total_cases=len(cases),
            open_cases=sum(1 for c in cases if c.case_status in (CaseStatus.OPEN, CaseStatus.INVESTIGATING)),
            pending_approval_cases=sum(1 for c in cases if c.case_status == CaseStatus.PENDING_APPROVAL),
            contained_cases=sum(1 for c in cases if c.case_status == CaseStatus.CONTAINED),
            false_positive_cases=sum(1 for c in cases if c.case_status == CaseStatus.FALSE_POSITIVE),
            critical_high_alerts=sum(
                1 for a in alerts if a.severity in (AlertSeverity.CRITICAL, AlertSeverity.HIGH)
            ),
            live_execution_metrics=live_exec_metrics,
            live_classification_metrics=live_class_metrics,
            fixture_benchmark_metrics=bench_class_metrics,
            fixture_execution_metrics=bench_exec_metrics,
            historical_series=historical,
            calculated_at=utc_now(),
        )

    def _compute_classification_block(
        self,
        *,
        decisions: list[SecurityDecisionRecord],
        total_alerts: int,
    ) -> ClassificationMetricsBlock:
        reasons: list[str] = []
        labeled = [d for d in decisions if d.ground_truth_label in ("malicious", "benign")]
        tp = fp = fn = tn = 0
        for d in labeled:
            predicted_pos = d.classification in _POSITIVE_CLASSIFICATIONS
            actual_pos = d.ground_truth_label == "malicious"
            if predicted_pos and actual_pos:
                tp += 1
            elif predicted_pos and not actual_pos:
                fp += 1
            elif not predicted_pos and actual_pos:
                fn += 1
            else:
                tn += 1

        analyzed_alerts = len({d.alert_id for d in decisions})
        coverage = round(analyzed_alerts / total_alerts, 4) if total_alerts > 0 else None
        if total_alerts == 0:
            reasons.append("Detection coverage undefined: zero alerts in scope.")

        if tp + fp > 0:
            precision: Optional[float] = round(tp / (tp + fp), 4)
        else:
            precision = None
            reasons.append("Precision undefined: TP + FP = 0 (no labeled positive predictions).")

        if tp + fn > 0:
            recall: Optional[float] = round(tp / (tp + fn), 4)
        else:
            recall = None
            reasons.append("Recall undefined: TP + FN = 0 (no labeled malicious ground-truth samples).")

        if precision is not None and recall is not None and (precision + recall) > 0:
            f1: Optional[float] = round((2 * precision * recall) / (precision + recall), 4)
        else:
            f1 = None
            reasons.append("F1-score undefined: Precision or Recall is undefined or both are zero.")

        return ClassificationMetricsBlock(
            sample_count=len(labeled),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            true_negatives=tn,
            detection_coverage=coverage,
            precision=precision,
            recall=recall,
            f1_score=f1,
            undefined_reasons=reasons,
        )

    def _compute_execution_block(
        self,
        *,
        executions: list[Execution],
        steps: list[ExecutionStep],
        approvals: list[ApprovalRequest],
        containments: list[SimulatedContainmentAction],
        decisions: list[SecurityDecisionRecord],
    ) -> ExecutionMetricsBlock:
        reasons: list[str] = []
        total_exec = len(executions)
        completed = sum(1 for e in executions if e.execution_status == ExecutionStatus.COMPLETED)
        waiting = sum(1 for e in executions if e.execution_status == ExecutionStatus.WAITING_APPROVAL)
        active = sum(
            1
            for e in executions
            if e.execution_status
            in (ExecutionStatus.PENDING, ExecutionStatus.RUNNING, ExecutionStatus.WAITING_APPROVAL)
        )
        failed = sum(1 for e in executions if e.execution_status == ExecutionStatus.FAILED)
        rolled_back_execs = sum(1 for e in executions if e.execution_status == ExecutionStatus.ROLLED_BACK)

        terminal = completed + failed + rolled_back_execs
        success_rate = round(completed / terminal, 4) if terminal > 0 else None
        if terminal == 0:
            reasons.append("Execution success rate undefined: no terminal playbook executions yet.")

        total_steps = len(steps)
        attempted_steps = [s for s in steps if s.status in (StepStatus.COMPLETED, StepStatus.FAILED)]
        failed_steps = sum(1 for s in attempted_steps if s.status == StepStatus.FAILED)
        failed_step_rate = round(failed_steps / len(attempted_steps), 4) if attempted_steps else None
        if not attempted_steps:
            reasons.append("Failed-step rate undefined: no execution steps have reached a terminal attempted state.")

        durations = [e.duration_ms for e in executions if e.duration_ms is not None]
        avg_exec_ms = round(sum(durations) / len(durations), 3) if durations else None

        latencies = [d.decision_latency_ms for d in decisions]
        avg_dec_ms = round(sum(latencies) / len(latencies), 3) if latencies else None

        decided_approvals = [
            a for a in approvals if a.status in (ApprovalStatus.APPROVED, ApprovalStatus.DENIED)
        ]
        denied_approvals = sum(1 for a in decided_approvals if a.status == ApprovalStatus.DENIED)
        denial_rate = (
            round(denied_approvals / len(decided_approvals), 4) if decided_approvals else None
        )
        if not decided_approvals:
            reasons.append("Approval denial rate undefined: no approval decisions recorded.")

        rev_actions = [c for c in containments if c.reversible]
        rollback_attempts = [
            c
            for c in rev_actions
            if c.rollback_status == RollbackStatus.ROLLED_BACK
            or c.status.value == "ROLLBACK_FAILED"
        ]
        rolled_back_actions = sum(1 for c in rollback_attempts if c.rollback_status == RollbackStatus.ROLLED_BACK)
        rollback_rate = round(rolled_back_actions / len(rollback_attempts), 4) if rollback_attempts else None
        if not rollback_attempts:
            reasons.append("Rollback success rate undefined: no rollback attempts have been recorded.")

        return ExecutionMetricsBlock(
            total_executions=total_exec,
            active_executions=active,
            completed_executions=completed,
            waiting_approval_executions=waiting,
            failed_executions=failed,
            rolled_back_executions=rolled_back_execs,
            total_steps=total_steps,
            failed_steps=failed_steps,
            successful_execution_rate=success_rate,
            failed_step_rate=failed_step_rate,
            average_playbook_execution_ms=avg_exec_ms,
            average_decision_latency_ms=avg_dec_ms,
            total_approvals=len(approvals),
            denied_approvals=denied_approvals,
            approval_denial_rate=denial_rate,
            total_reversible_actions=len(rev_actions),
            rolled_back_actions=rolled_back_actions,
            rollback_success_rate=rollback_rate,
            undefined_reasons=reasons,
        )
