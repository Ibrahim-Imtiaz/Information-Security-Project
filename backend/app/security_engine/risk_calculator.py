from app.models.enums import AlertSeverity
from app.security_engine.rule_engine import RuleEvaluationResult

_SEVERITY_RANK = {
    AlertSeverity.LOW: 1,
    AlertSeverity.MEDIUM: 2,
    AlertSeverity.HIGH: 3,
    AlertSeverity.CRITICAL: 4,
}


class RiskCalculator:
    """
    D. Risk / Severity Calculator: Computes deterministic severity and confidence
    from rule evaluation output and matched evidence.
    """

    def compute(
        self,
        declared_severity: AlertSeverity,
        rule_result: RuleEvaluationResult,
    ) -> tuple[AlertSeverity, float]:
        if rule_result.classification in ("FALSE_POSITIVE", "BENIGN_ARTIFACT"):
            return AlertSeverity.LOW, 0.92

        final_sev = (
            rule_result.suggested_severity
            if _SEVERITY_RANK[rule_result.suggested_severity] >= _SEVERITY_RANK[declared_severity]
            else declared_severity
        )

        score = 0.55
        if rule_result.evidence:
            score += min(0.25, 0.1 * len(rule_result.evidence))
        if final_sev == AlertSeverity.CRITICAL:
            score += 0.15
        elif final_sev == AlertSeverity.HIGH:
            score += 0.10

        return final_sev, round(min(score, 0.99), 2)
