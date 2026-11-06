from dataclasses import dataclass, field
from typing import Any

from app.models.enums import AlertSeverity
from app.security_engine.indicator_extractor import ExtractedIndicators
from app.security_engine.mock_enrichment import MockEnrichmentEngine


@dataclass
class RuleEvaluationResult:
    rule_name: str
    rule_version: str
    classification: str
    predicted_malicious: bool
    threshold: dict[str, Any]
    matched_indicators: dict[str, Any]
    evidence: list[dict[str, Any]] = field(default_factory=list)
    reasoning_points: list[str] = field(default_factory=list)
    recommended_action: str = "INVESTIGATE"
    suggested_severity: AlertSeverity = AlertSeverity.MEDIUM


class RuleEngine:
    """
    C. Deterministic Rule Engine: Evaluates normalized alerts and extracted IOCs
    against local mock intelligence and explicit thresholds.
    """

    def __init__(self, enrichment: MockEnrichmentEngine) -> None:
        self.enrichment = enrichment

    def evaluate(
        self,
        normalized_payload: dict[str, Any],
        extracted: ExtractedIndicators,
    ) -> RuleEvaluationResult:
        alert_type = str(normalized_payload.get("alert_type", "")).lower()
        title_desc = f"{normalized_payload.get('title', '')} {normalized_payload.get('description', '')}".lower()
        incoming_sev = AlertSeverity(normalized_payload.get("severity", "MEDIUM"))

        evidence: list[dict[str, Any]] = []
        reasoning: list[str] = []

        ip_results = [
            self.enrichment.check_ip_reputation(ip, allow_simulated_failure=False)
            for ip in extracted.ips
        ]
        domain_results = [self.enrichment.check_domain_reputation(d) for d in extracted.domains]
        hash_results = [self.enrichment.check_malware_hash(h) for h in extracted.hashes]

        # 1. Check authorized internal scanner / false-positive suppression first
        benign_ips = [r for r in ip_results if r["result"] == "KNOWN_BENIGN"]
        malicious_ips = [r for r in ip_results if r["result"] == "MALICIOUS"]
        suspicious_ips = [r for r in ip_results if r["result"] == "SUSPICIOUS"]
        phishing_domains = [r for r in domain_results if r["result"] in ("KNOWN_PHISHING", "SUSPICIOUS")]
        malicious_hashes = [r for r in hash_results if r["result"] == "KNOWN_MALICIOUS"]
        benign_hashes = [r for r in hash_results if r["result"] == "KNOWN_BENIGN"]

        if (
            benign_ips
            and not malicious_ips
            and not phishing_domains
            and not malicious_hashes
            and ("scanner" in title_desc or "port_scan" in alert_type or "false_positive" in alert_type)
        ):
            for r in benign_ips:
                evidence.append(r)
                reasoning.append(r["explanation"])
            reasoning.append("Activity matches registered internal QA scanner threshold with zero malicious IOCs.")
            return RuleEvaluationResult(
                rule_name="RULE-FP-004_AUTHORIZED_SCANNER",
                rule_version="1.0.0",
                classification="FALSE_POSITIVE",
                predicted_malicious=False,
                threshold={"require_known_benign_ip": True, "max_malicious_iocs": 0},
                matched_indicators={"ips": extracted.ips, "hostnames": extracted.hostnames},
                evidence=evidence,
                reasoning_points=reasoning,
                recommended_action="CLOSE_AS_FALSE_POSITIVE",
                suggested_severity=AlertSeverity.LOW,
            )

        # 2. Phishing detection rule
        if "phish" in alert_type or phishing_domains:
            for r in phishing_domains:
                evidence.append(r)
                reasoning.append(r["explanation"])
            if extracted.urls:
                reasoning.append(f"URL indicator extracted: {extracted.urls[0]}.")
            if not reasoning:
                reasoning.append(f"Alert type '{alert_type}' matched deterministic phishing triage rule.")
            return RuleEvaluationResult(
                rule_name="RULE-PHISH-001_CREDENTIAL_PHISHING",
                rule_version="1.0.0",
                classification="PHISHING",
                predicted_malicious=True,
                threshold={"min_suspicious_domains_or_phish_type": 1},
                matched_indicators={
                    "domains": extracted.domains,
                    "urls": extracted.urls,
                    "emails": extracted.emails,
                    "usernames": extracted.usernames,
                },
                evidence=evidence,
                reasoning_points=reasoning,
                recommended_action="INVESTIGATE_AND_REQUEST_CONTAINMENT_APPROVAL",
                suggested_severity=AlertSeverity.HIGH,
            )

        # 3. Malware hash detection rule
        if malicious_hashes or "malware" in alert_type:
            for r in hash_results:
                evidence.append(r)
                reasoning.append(r["explanation"])
            if benign_hashes and not malicious_hashes:
                return RuleEvaluationResult(
                    rule_name="RULE-MALW-BENIGN-003",
                    rule_version="1.0.0",
                    classification="BENIGN_ARTIFACT",
                    predicted_malicious=False,
                    threshold={"hash_verdict": "KNOWN_BENIGN"},
                    matched_indicators={"hashes": extracted.hashes},
                    evidence=evidence,
                    reasoning_points=reasoning,
                    recommended_action="CLOSE_AS_FALSE_POSITIVE",
                    suggested_severity=AlertSeverity.LOW,
                )
            return RuleEvaluationResult(
                rule_name="RULE-MALW-003_HASH_MATCH",
                rule_version="1.0.0",
                classification="MALWARE_DETECTION",
                predicted_malicious=True,
                threshold={"malicious_hash_matches": 1},
                matched_indicators={
                    "hashes": extracted.hashes,
                    "hostnames": extracted.hostnames,
                    "usernames": extracted.usernames,
                },
                evidence=evidence,
                reasoning_points=reasoning,
                recommended_action="REQUEST_APPROVAL_FOR_ACCOUNT_SUSPENSION",
                suggested_severity=AlertSeverity.CRITICAL,
            )

        # 4. Brute-force authentication rule
        if "brute" in alert_type or extracted.failed_attempts >= 10:
            for r in malicious_ips + suspicious_ips:
                evidence.append(r)
                reasoning.append(r["explanation"])
            if extracted.failed_attempts >= 10:
                reasoning.append(
                    f"Failed login count ({extracted.failed_attempts}) meets/exceeds threshold (>= 10)."
                )
            return RuleEvaluationResult(
                rule_name="RULE-BRUTE-002_AUTH_FAILURE_BURST",
                rule_version="1.0.0",
                classification="BRUTE_FORCE",
                predicted_malicious=True,
                threshold={"min_failed_attempts": 10},
                matched_indicators={
                    "ips": extracted.ips,
                    "usernames": extracted.usernames,
                    "failed_attempts": extracted.failed_attempts,
                },
                evidence=evidence,
                reasoning_points=reasoning,
                recommended_action="REQUEST_APPROVAL_FOR_IP_BLOCK",
                suggested_severity=AlertSeverity.HIGH if extracted.failed_attempts < 100 else AlertSeverity.CRITICAL,
            )

        # 5. Unauthorized access / suspicious admin / suspicious login
        if any(k in alert_type for k in ("suspicious", "unauthorized", "privilege", "admin")):
            for r in malicious_ips + suspicious_ips:
                evidence.append(r)
                reasoning.append(r["explanation"])
            if not reasoning:
                reasoning.append(
                    f"Alert type '{alert_type}' matched identity & access anomaly rule."
                )
            is_critical = incoming_sev == AlertSeverity.CRITICAL or bool(malicious_ips)
            return RuleEvaluationResult(
                rule_name="RULE-AUTH-005_ACCESS_ANOMALY",
                rule_version="1.0.0",
                classification="UNAUTHORIZED_OR_SUSPICIOUS_ACCESS",
                predicted_malicious=True,
                threshold={"severity_at_least": "MEDIUM"},
                matched_indicators={
                    "ips": extracted.ips,
                    "usernames": extracted.usernames,
                    "hostnames": extracted.hostnames,
                },
                evidence=evidence,
                reasoning_points=reasoning,
                recommended_action="ENRICH_AND_REQUEST_CONTAINMENT_APPROVAL",
                suggested_severity=AlertSeverity.CRITICAL if is_critical else incoming_sev,
            )

        # 6. Fallback deterministic rule for custom simulated events / step-failure probes
        for r in ip_results + domain_results + hash_results:
            evidence.append(r)
        is_malicious_fallback = bool(malicious_ips or incoming_sev in (AlertSeverity.HIGH, AlertSeverity.CRITICAL))
        reasoning.append(
            f"Evaluated custom alert type '{alert_type}' using baseline deterministic triage thresholds."
        )
        return RuleEvaluationResult(
            rule_name="RULE-GEN-006_BASELINE_TRIAGE",
            rule_version="1.0.0",
            classification="CUSTOM_SIMULATED_INCIDENT" if is_malicious_fallback else "LOW_RISK_OBSERVATION",
            predicted_malicious=is_malicious_fallback,
            threshold={"severity_escalation_threshold": "HIGH"},
            matched_indicators=extracted.to_dict(),
            evidence=evidence,
            reasoning_points=reasoning,
            recommended_action="MONITOR_AND_ENRICH" if not is_malicious_fallback else "INVESTIGATE",
            suggested_severity=incoming_sev,
        )
