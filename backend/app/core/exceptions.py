from typing import Any, Optional


class AppError(Exception):
    """Base application error producing safe, machine-readable API error envelopes."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 400,
        details: Optional[list[dict[str, Any]]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or []


class AuthenticationError(AppError):
    def __init__(self, code: str = "AUTH_REQUIRED", message: str = "Authentication required.") -> None:
        super().__init__(code=code, message=message, status_code=401)


class AuthorizationError(AppError):
    def __init__(
        self,
        code: str = "FORBIDDEN",
        message: str = "You do not have permission to perform this action.",
    ) -> None:
        super().__init__(code=code, message=message, status_code=403)


class ConflictError(AppError):
    def __init__(self, code: str = "CONFLICT", message: str = "Resource conflict.") -> None:
        super().__init__(code=code, message=message, status_code=409)


class NotFoundError(AppError):
    def __init__(self, code: str = "NOT_FOUND", message: str = "Requested resource was not found.") -> None:
        super().__init__(code=code, message=message, status_code=404)


class RateLimitError(AppError):
    def __init__(self, retry_after: int = 60) -> None:
        super().__init__(
            code="RATE_LIMIT_EXCEEDED",
            message="Too many requests. Please wait before trying again.",
            status_code=429,
        )
        self.retry_after = retry_after


class ImmutableRecordError(AppError):
    def __init__(self, message: str = "Audit records are append-only and cannot be modified or deleted.") -> None:
        super().__init__(code="IMMUTABLE_AUDIT_RECORD", message=message, status_code=409)
