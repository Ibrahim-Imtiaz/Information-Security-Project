from typing import Any

from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.repositories.alert_repo import AlertRepository

# Seeded local mock threat-intelligence fixtures.
# Explicitly labeled SIMULATED_LOCAL_FIXTURE — never represents real external APIs.
MOCK_IP_INTEL: dict[str, dict[str, Any]] = {
    "192.0.2.10": {
        "verdict": "KNOWN_BENIGN",
        "confidence": 0.95,
        "category": "authorized_internal_qa_scanner",
        "explanation": "192.0.2.10 matches the seeded authorized internal QA scanner fixture.",
    },
    "192.0.2.50": {
        "verdict": "KNOWN_BENIGN",
        "confidence": 0.9,
        "category": "internal_test_target",
        "explanation": "192.0.2.50 matches the seeded internal test application fixture.",
    },
    "198.51.100.88": {
        "verdict": "SUSPICIOUS",
        "confidence": 0.72,
        "category": "anomalous_remote_login_source",
        "explanation": "198.51.100.88 is flagged as suspicious in the local mock IP reputation fixture.",
    },
    "198.51.100.44": {
        "verdict": "MALICIOUS",
        "confidence": 0.93,
        "category": "seeded_brute_force_source",
        "explanation": "198.51.100.44 matches a seeded malicious brute-force actor in local fixtures.",
    },
    "203.0.113.77": {
        "verdict": "MALICIOUS",
        "confidence": 0.91,
        "category": "seeded_c2_or_privilege_abuse",
        "explanation": "203.0.113.77 matches a seeded malicious source IP in local fixtures.",
    },
}

MOCK_DOMAIN_INTEL: dict[str, dict[str, Any]] = {
    "internal.example": {
        "verdict": "TRUSTED",
        "confidence": 0.98,
        "category": "simulated_corporate_domain",
        "explanation": "internal.example is listed as a trusted simulated corporate domain.",
    },
    "qa-scanner.internal.example": {
        "verdict": "TRUSTED",
        "confidence": 0.98,
        "category": "simulated_corporate_scanner",
        "explanation": "qa-scanner.internal.example is a trusted internal scanner host.",
    },
    "payroll-verify.example": {
        "verdict": "SUSPICIOUS",
        "confidence": 0.84,
        "category": "lookalike_sender_domain",
        "explanation": "payroll-verify.example has a suspicious lookalike reputation in the local fixture.",
    },
    "login-check.payroll-verify.example": {
        "verdict": "KNOWN_PHISHING",
        "confidence": 0.96,
        "category": "seeded_credential_harvest_url",
        "explanation": "login-check.payroll-verify.example matches a seeded known phishing domain fixture.",
    },
    "evil-auth.example": {
        "verdict": "KNOWN_PHISHING",
        "confidence": 0.95,
        "category": "seeded_phishing_domain",
        "explanation": "evil-auth.example matches a seeded phishing domain fixture.",
    },
}

MOCK_HASH_INTEL: dict[str, dict[str, Any]] = {
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "verdict": "KNOWN_MALICIOUS",
        "confidence": 0.99,
        "family": "Simulated.TestArtifact.EICARLike",
        "explanation": "SHA-256 hash matches the deterministic simulated malicious artifact fixture.",
    },
    "0000000000000000000000000000000000000000000000000000000000000001": {
        "verdict": "KNOWN_BENIGN",
        "confidence": 0.97,
        "family": "Simulated.BenignBinary",
        "explanation": "SHA-256 hash matches the deterministic simulated benign binary fixture.",
    },
}

# Sentinel IP reserved to deterministically test transient failure & retry logic
SIMULATED_UNREACHABLE_IPS = {"203.0.113.99"}


class SimulatedEnrichmentFailure(RuntimeError):
    """Raised when a simulated mock lookup hits a deterministic failure fixture."""


class MockEnrichmentEngine:
    """
    G. Mock Enrichment Engine: Controlled local threat-intelligence lookups.
    All outputs are explicitly marked SIMULATED_LOCAL_FIXTURE.
    """

    def __init__(self, db: Session | None = None) -> None:
        self.db = db

    def check_ip_reputation(self, ip: str, *, allow_simulated_failure: bool = True) -> dict[str, Any]:
        cleaned = ip.strip()
        if allow_simulated_failure and cleaned in SIMULATED_UNREACHABLE_IPS:
            raise SimulatedEnrichmentFailure(
                f"Simulated enrichment timeout querying fixture node for IP {cleaned}."
            )

        intel = MOCK_IP_INTEL.get(
            cleaned,
            {
                "verdict": "UNKNOWN",
                "confidence": 0.35,
                "category": "unlisted_local_fixture",
                "explanation": f"IP {cleaned} has no malicious or benign entry in the local mock IP fixture.",
            },
        )
        return {
            "tool_name": "ip_reputation",
            "simulated_source": "SIMULATED_LOCAL_FIXTURE",
            "query_indicator": cleaned,
            "result": intel["verdict"],
            "confidence": intel["confidence"],
            "evidence": {"category": intel["category"], "fixture_matched": cleaned in MOCK_IP_INTEL},
            "explanation": f"[Simulated Local Fixture] {intel['explanation']}",
            "timestamp": utc_now().isoformat(),
        }

    def check_domain_reputation(self, domain: str) -> dict[str, Any]:
        cleaned = domain.strip().lower()
        intel = MOCK_DOMAIN_INTEL.get(cleaned)
        if intel is None and (cleaned.endswith(".internal.example") or cleaned == "internal.example"):
            intel = MOCK_DOMAIN_INTEL["internal.example"]
        if intel is None:
            intel = {
                "verdict": "UNKNOWN",
                "confidence": 0.35,
                "category": "unlisted_local_fixture",
                "explanation": f"Domain {cleaned} is not listed in the local mock domain fixture.",
            }
        return {
            "tool_name": "domain_reputation",
            "simulated_source": "SIMULATED_LOCAL_FIXTURE",
            "query_indicator": cleaned,
            "result": intel["verdict"],
            "confidence": intel["confidence"],
            "evidence": {"category": intel["category"], "fixture_matched": cleaned in MOCK_DOMAIN_INTEL},
            "explanation": f"[Simulated Local Fixture] {intel['explanation']}",
            "timestamp": utc_now().isoformat(),
        }

    def check_malware_hash(self, file_hash: str) -> dict[str, Any]:
        cleaned = file_hash.strip().lower()
        intel = MOCK_HASH_INTEL.get(
            cleaned,
            {
                "verdict": "UNKNOWN",
                "confidence": 0.3,
                "family": "Unknown",
                "explanation": f"Hash {cleaned[:16]}... is not present in the local mock hash fixture.",
            },
        )
        return {
            "tool_name": "malware_hash",
            "simulated_source": "SIMULATED_LOCAL_FIXTURE",
            "query_indicator": cleaned,
            "result": intel["verdict"],
            "confidence": intel["confidence"],
            "evidence": {"family": intel["family"], "fixture_matched": cleaned in MOCK_HASH_INTEL},
            "explanation": f"[Simulated Local Fixture] {intel['explanation']}",
            "timestamp": utc_now().isoformat(),
        }

    def correlate_related_events(
        self,
        *,
        alert_id: str,
        indicator_value: str,
        alert_type: str | None = None,
    ) -> dict[str, Any]:
        matches: list[dict[str, Any]] = []
        if self.db is not None:
            candidates = AlertRepository(self.db).find_related_alerts(
                exclude_alert_id=alert_id,
                limit=50,
            )
            needle = indicator_value.strip().lower()
            for cand in candidates:
                payload_text = str(cand.normalized_payload).lower()
                same_type = bool(alert_type and cand.alert_type == alert_type)
                has_indicator = bool(needle and needle in payload_text)
                if has_indicator or same_type:
                    matches.append(
                        {
                            "alert_id": cand.id,
                            "external_event_id": cand.external_event_id,
                            "alert_type": cand.alert_type,
                            "severity": cand.severity.value,
                            "match_reason": (
                                "shared_indicator" if has_indicator else "same_alert_type"
                            ),
                        }
                    )

        verdict = "CORRELATED_EVENTS_FOUND" if matches else "NO_RELATED_EVENTS"
        return {
            "tool_name": "related_event_correlation",
            "simulated_source": "SIMULATED_LOCAL_FIXTURE",
            "query_indicator": indicator_value,
            "result": verdict,
            "confidence": 0.85 if matches else 0.5,
            "evidence": {"related_count": len(matches), "related_alerts": matches[:10]},
            "explanation": (
                f"[Simulated Local Correlation] Found {len(matches)} related alert(s) matching '{indicator_value}' or type '{alert_type or 'any'}'."
            ),
            "timestamp": utc_now().isoformat(),
        }
