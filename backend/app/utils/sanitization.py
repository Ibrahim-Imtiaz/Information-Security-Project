from contextvars import ContextVar
from typing import Any

correlation_id_ctx: ContextVar[str] = ContextVar("correlation_id", default="")

_SENSITIVE_KEY_MARKERS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "session",
    "private_key",
    "credential",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return any(marker in lowered for marker in _SENSITIVE_KEY_MARKERS)


def sanitize_metadata(value: Any, depth: int = 0) -> Any:
    """
    Recursively redact sensitive fields from audit metadata before persistence.
    Prevents passwords, session tokens, API keys, or cookies from leaking into audit logs.
    """
    if depth > 6:
        return "[TRUNCATED]"

    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = sanitize_metadata(v, depth + 1)
        return sanitized

    if isinstance(value, list):
        return [sanitize_metadata(item, depth + 1) for item in value[:100]]

    if isinstance(value, str):
        if len(value) > 512:
            return value[:512] + "...[TRUNCATED]"
        return value

    if isinstance(value, (int, float, bool)) or value is None:
        return value

    return str(value)[:512]
