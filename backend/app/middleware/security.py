import json
import uuid

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.utils.sanitization import correlation_id_ctx


class RequestSizeLimitMiddleware:
    """
    Pure ASGI middleware enforcing maximum request body size to mitigate
    oversized payload / DoS attacks.
    """

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers") or [])
        content_length_raw = headers.get(b"content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw.decode("ascii"))
                if content_length > self.max_body_bytes:
                    await self._send_too_large(scope, send)
                    return
            except ValueError:
                pass

        received_bytes = 0

        async def limited_receive() -> Message:
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                body = message.get("body", b"")
                received_bytes += len(body)
                if received_bytes > self.max_body_bytes:
                    raise _PayloadTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _PayloadTooLarge:
            await self._send_too_large(scope, send)

    async def _send_too_large(self, scope: Scope, send: Send) -> None:
        corr_id = correlation_id_ctx.get() or str(uuid.uuid4())
        payload = json.dumps(
            {
                "error": {
                    "code": "PAYLOAD_TOO_LARGE",
                    "message": "Request payload exceeds the maximum allowed size.",
                    "correlation_id": corr_id,
                    "details": [],
                }
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"x-correlation-id", corr_id.encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})


class _PayloadTooLarge(Exception):
    pass


class CorrelationAndSecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Assigns correlation IDs and defensive HTTP security headers on all responses."""

    async def dispatch(self, request: Request, call_next) -> Response:
        incoming_corr = request.headers.get("X-Correlation-ID", "").strip()
        corr_id = incoming_corr[:64] if incoming_corr else str(uuid.uuid4())
        token = correlation_id_ctx.set(corr_id)
        try:
            response = await call_next(request)
        finally:
            correlation_id_ctx.reset(token)

        response.headers["X-Correlation-ID"] = corr_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        return response
