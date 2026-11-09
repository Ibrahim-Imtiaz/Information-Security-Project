import csv
import io
import json
from typing import Any

from sqlalchemy.orm import Session

from app.core.exceptions import AppError, NotFoundError
from app.core.security import utc_now
from app.models.entities import User
from app.models.enums import AuditOutcome
from app.repositories.alert_repo import CaseRepository
from app.repositories.audit_repo import AuditRepository
from app.security_engine.metrics_calculator import MetricsCalculator
from app.services.audit_service import AuditService
from app.utils.sanitization import sanitize_metadata


class ReportService:
    """Generates sanitized JSON and CSV evidence/compliance reports and audits exports."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.cases = CaseRepository(db)
        self.audits = AuditRepository(db)
        self.audit_svc = AuditService(db)

    @staticmethod
    def _sanitize_csv_cell(value: Any) -> str:
        text = "" if value is None else str(value)
        if text.startswith(("=", "+", "-", "@", "\t", "\r")):
            return "'" + text
        return text

    def export_case_report(self, *, case_id: str, fmt: str, actor: User) -> tuple[str, str, str]:
        case = self.cases.get_full_detail(case_id)
        if case is None:
            raise NotFoundError(code="CASE_NOT_FOUND", message="Case not found.")

        report_data: dict[str, Any] = {
            "report_type": "INCIDENTFLOW_CASE_EVIDENCE_REPORT",
            "generated_at": utc_now().isoformat(),
            "case_id": case.id,
            "case_status": case.case_status.value,
            "risk_severity": case.risk_severity.value,
            "final_decision": case.decision,
            "explanation": case.explanation,
            "alert_summary": {
                "alert_id": case.alert.id if case.alert else None,
                "external_event_id": case.alert.external_event_id if case.alert else None,
                "source": case.alert.source if case.alert else None,
                "alert_type": case.alert.alert_type if case.alert else None,
                "severity": case.alert.severity.value if case.alert else None,
                "normalized_payload": sanitize_metadata(case.alert.normalized_payload) if case.alert else {},
            },
            "decisions_and_rules": [
                {
                    "decision_id": d.id,
                    "rule_name": d.rule_name,
                    "rule_version": d.rule_version,
                    "classification": d.classification,
                    "severity": d.severity.value,
                    "confidence_score": d.confidence_score,
                    "threshold": d.threshold,
                    "matched_indicators": d.matched_indicators,
                    "evidence": d.evidence,
                    "reasoning": d.reasoning,
                    "recommended_action": d.recommended_action,
                    "decision_latency_ms": d.decision_latency_ms,
                    "timestamp": d.created_at.isoformat(),
                }
                for d in case.decisions
            ],
            "enrichment_results": [
                {
                    "id": e.id,
                    "tool_name": e.tool_name,
                    "result": e.result,
                    "evidence": e.evidence,
                    "timestamp": e.created_at.isoformat(),
                }
                for e in case.enrichments
            ],
            "executions": [
                {
                    "execution_id": ex.id,
                    "playbook_id": ex.playbook_id,
                    "playbook_version": ex.playbook_version,
                    "status": ex.execution_status.value,
                    "duration_ms": ex.duration_ms,
                    "started_at": ex.started_at.isoformat() if ex.started_at else None,
                    "ended_at": ex.ended_at.isoformat() if ex.ended_at else None,
                    "steps": [
                        {
                            "step_order": st.step_order,
                            "step_name": st.step_name,
                            "step_type": st.step_type,
                            "status": st.status.value,
                            "explanation": st.explanation,
                        }
                        for st in ex.steps
                    ],
                    "approvals": [
                        {
                            "approval_id": ap.id,
                            "requested_action": ap.requested_action,
                            "target": ap.target,
                            "status": ap.status.value,
                            "reason": ap.reason,
                            "decided_at": ap.decided_at.isoformat() if ap.decided_at else None,
                        }
                        for ap in ex.approval_requests
                    ],
                }
                for ex in case.executions
            ],
            "containment_and_rollback": [
                {
                    "action_id": c.id,
                    "action_type": c.action_type,
                    "target": c.target,
                    "status": c.status.value,
                    "reversible": c.reversible,
                    "rollback_status": c.rollback_status.value,
                    "original_state": c.original_state,
                    "new_state": c.new_state,
                    "rollback_state": c.rollback_state,
                    "rollback_reason": c.rollback_reason,
                    "created_at": c.created_at.isoformat(),
                    "rolled_back_at": c.rolled_back_at.isoformat() if c.rolled_back_at else None,
                }
                for c in case.containment_actions
            ],
            "timeline": [
                {
                    "timestamp": ev.created_at.isoformat(),
                    "event_name": ev.event_name,
                    "actor": ev.actor,
                    "status": ev.status,
                    "explanation": ev.explanation,
                    "correlation_id": ev.correlation_id,
                }
                for ev in case.timeline_events
            ],
        }

        sanitized_report = sanitize_metadata(report_data)
        self.audit_svc.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="REPORT_EXPORTED",
            resource_type="case",
            resource_id=case.id,
            outcome=AuditOutcome.SUCCESS,
            metadata={"export_type": "CASE", "format": fmt},
        )
        self.db.commit()

        if fmt.upper() == "CSV":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["timestamp", "event_name", "actor", "status", "explanation", "correlation_id"])
            for ev in case.timeline_events:
                writer.writerow(
                    [
                        self._sanitize_csv_cell(ev.created_at.isoformat()),
                        self._sanitize_csv_cell(ev.event_name),
                        self._sanitize_csv_cell(ev.actor),
                        self._sanitize_csv_cell(ev.status),
                        self._sanitize_csv_cell(ev.explanation),
                        self._sanitize_csv_cell(ev.correlation_id),
                    ]
                )
            return buf.getvalue(), "text/csv", f"incidentflow-case-{case.id[:8]}.csv"

        return json.dumps(sanitized_report, indent=2), "application/json", f"incidentflow-case-{case.id[:8]}.json"

    def export_audit_report(self, *, fmt: str, actor: User) -> tuple[str, str, str]:
        events = self.audits.list_events(limit=200)
        rows = [
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat(),
                "actor": e.actor,
                "actor_role": e.actor_role,
                "action": e.action,
                "resource_type": e.resource_type,
                "resource_id": e.resource_id,
                "outcome": e.outcome.value,
                "sanitized_metadata": sanitize_metadata(e.sanitized_metadata),
                "correlation_id": e.correlation_id,
            }
            for e in events
        ]
        self.audit_svc.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="REPORT_EXPORTED",
            resource_type="audit_events",
            resource_id=None,
            outcome=AuditOutcome.SUCCESS,
            metadata={"export_type": "AUDIT", "format": fmt, "count": len(rows)},
        )
        self.db.commit()

        if fmt.upper() == "CSV":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["id", "timestamp", "actor", "actor_role", "action", "resource_type", "resource_id", "outcome", "correlation_id"])
            for r in rows:
                writer.writerow([
                    self._sanitize_csv_cell(r["id"]),
                    self._sanitize_csv_cell(r["timestamp"]),
                    self._sanitize_csv_cell(r["actor"]),
                    self._sanitize_csv_cell(r["actor_role"]),
                    self._sanitize_csv_cell(r["action"]),
                    self._sanitize_csv_cell(r["resource_type"]),
                    self._sanitize_csv_cell(r["resource_id"]),
                    self._sanitize_csv_cell(r["outcome"]),
                    self._sanitize_csv_cell(r["correlation_id"]),
                ])
            return buf.getvalue(), "text/csv", "incidentflow-audit-report.csv"

        return json.dumps({"generated_at": utc_now().isoformat(), "events": rows}, indent=2), "application/json", "incidentflow-audit-report.json"

    def export_metrics_report(self, *, fmt: str, actor: User) -> tuple[str, str, str]:
        metrics = MetricsCalculator(self.db).compute().model_dump(mode="json")
        self.audit_svc.record(
            actor=f"user:{actor.id}:{actor.username}",
            actor_role=actor.role.value,
            action="REPORT_EXPORTED",
            resource_type="metrics",
            resource_id=None,
            outcome=AuditOutcome.SUCCESS,
            metadata={"export_type": "METRICS", "format": fmt},
        )
        self.db.commit()

        if fmt.upper() == "CSV":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["section", "metric", "value"])
            for k in ("total_alerts", "total_cases", "open_cases", "pending_approval_cases", "contained_cases", "false_positive_cases", "critical_high_alerts"):
                writer.writerow([
                    self._sanitize_csv_cell("overview"),
                    self._sanitize_csv_cell(k),
                    self._sanitize_csv_cell(metrics[k]),
                ])
            for sec in ("live_execution_metrics", "live_classification_metrics", "fixture_benchmark_metrics"):
                for mk, mv in metrics[sec].items():
                    if not isinstance(mv, list):
                        writer.writerow([
                            self._sanitize_csv_cell(sec),
                            self._sanitize_csv_cell(mk),
                            self._sanitize_csv_cell(mv),
                        ])
            return buf.getvalue(), "text/csv", "incidentflow-metrics-report.csv"

        if fmt.upper() != "JSON":
            raise AppError(code="INVALID_EXPORT_FORMAT", message="Format must be JSON or CSV.", status_code=400)

        return json.dumps(metrics, indent=2), "application/json", "incidentflow-metrics-report.json"
