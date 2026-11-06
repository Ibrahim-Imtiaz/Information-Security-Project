import time
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.models.entities import Alert, Case, SecurityDecisionRecord
from app.models.enums import AlertSeverity
from app.repositories.playbook_repo import DecisionRepository
from app.security_engine.indicator_extractor import ExtractedIndicators, extract_indicators
from app.security_engine.mock_enrichment import MockEnrichmentEngine
from app.security_engine.risk_calculator import RiskCalculator
from app.security_engine.rule_engine import RuleEngine, RuleEvaluationResult


@dataclass
class AnalysisOutput:
    extracted: ExtractedIndicators
    rule_result: RuleEvaluationResult
    final_severity: AlertSeverity
    confidence_score: float
    decision_record: SecurityDecisionRecord
    reasoning_text: str


class AlertAnalyzer:
    """
    A. Alert Analyzer: Coordinates indicator extraction, deterministic rule evaluation,
    and severity scoring while recording exact processing latency.
    """

    def __init__(self, db: Session) -> None:
        self.db = db
        self.enrichment = MockEnrichmentEngine(db)
        self.rule_engine = RuleEngine(self.enrichment)
        self.risk_calc = RiskCalculator()
        self.decisions = DecisionRepository(db)

    def analyze(
        self,
        *,
        alert: Alert,
        case: Case,
        is_benchmark_run: bool = False,
    ) -> AnalysisOutput:
        start = time.perf_counter()

        extracted = extract_indicators(alert.normalized_payload)
        rule_result = self.rule_engine.evaluate(alert.normalized_payload, extracted)
        final_severity, confidence = self.risk_calc.compute(alert.severity, rule_result)

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)
        reasoning_text = " ".join(rule_result.reasoning_points)

        record = SecurityDecisionRecord(
            case_id=case.id,
            alert_id=alert.id,
            rule_name=rule_result.rule_name,
            rule_version=rule_result.rule_version,
            classification=rule_result.classification,
            severity=final_severity,
            confidence_score=confidence,
            threshold=rule_result.threshold,
            matched_indicators=rule_result.matched_indicators,
            evidence=rule_result.evidence,
            reasoning=reasoning_text,
            recommended_action=rule_result.recommended_action,
            decision_latency_ms=elapsed_ms,
            ground_truth_label=alert.ground_truth,
            is_benchmark_run=is_benchmark_run,
        )
        self.decisions.create(record)

        case.risk_severity = final_severity
        case.decision = rule_result.classification
        case.explanation = reasoning_text

        return AnalysisOutput(
            extracted=extracted,
            rule_result=rule_result,
            final_severity=final_severity,
            confidence_score=confidence,
            decision_record=record,
            reasoning_text=reasoning_text,
        )
