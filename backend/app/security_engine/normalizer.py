import hashlib
import json

from app.core.security import utc_now
from app.schemas.alert import AlertSubmitRequest, NormalizedAlert
from app.utils.sanitization import sanitize_metadata


def normalize_alert(payload: AlertSubmitRequest) -> NormalizedAlert:
    """
    Convert a validated alert submission into IncidentFlow's canonical NormalizedAlert.
    Strips unset optional indicators and sanitizes metadata so downstream analysis
    receives deterministic, safe inputs.
    """
    cleaned_indicators = {
        k: v for k, v in payload.indicators.model_dump().items() if v is not None and v != ""
    }
    sanitized_meta = sanitize_metadata(payload.metadata) if payload.metadata else {}
    return NormalizedAlert(
        external_event_id=payload.external_event_id.strip(),
        source=payload.source.strip().lower(),
        alert_type=payload.alert_type.strip().lower(),
        severity=payload.severity,
        title=payload.title.strip(),
        description=payload.description.strip(),
        observed_at=payload.observed_at or utc_now(),
        indicators=cleaned_indicators,
        tags=sorted(set(payload.raw_tags)),
        metadata=sanitized_meta if isinstance(sanitized_meta, dict) else {},
    )


def compute_request_fingerprint(payload: AlertSubmitRequest) -> str:
    """
    Compute a deterministic SHA-256 fingerprint of the canonicalized alert request
    to detect idempotent replays vs conflicting payloads for the same key.
    """
    canonical_dict = payload.model_dump(mode="json")
    serialized = json.dumps(canonical_dict, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
