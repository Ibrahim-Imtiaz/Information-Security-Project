import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

import app.models  # noqa: F401 - ensure all SQLAlchemy models are registered before metadata creation
from app.api.v1 import api_router
from app.core.config import get_settings
from app.core.database import ensure_schema_upgraded, engine
from app.core.exceptions import AppError, RateLimitError
from app.middleware.security import (
    CorrelationAndSecurityHeadersMiddleware,
    RequestSizeLimitMiddleware,
)
from app.utils.sanitization import correlation_id_ctx

logger = logging.getLogger("incidentflow")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_schema_upgraded(engine)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    if settings.app_env.lower() == "production" and not settings.cookie_secure:
        raise RuntimeError("COOKIE_SECURE must be true when APP_ENV=production.")

    app = FastAPI(
        title="IncidentFlow: Automated Security Response Orchestrator",
        version="0.3.0-part3",
        docs_url="/api/docs" if settings.app_env != "production" else None,
        redoc_url=None,
        lifespan=lifespan,
    )

    # Middleware order: outer-most executes first
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token", "Idempotency-Key", "X-Correlation-ID"],
    )
    app.add_middleware(CorrelationAndSecurityHeadersMiddleware)
    app.add_middleware(RequestSizeLimitMiddleware, max_body_bytes=settings.max_request_body_bytes)

    @app.exception_handler(RateLimitError)
    async def handle_rate_limit(_request: Request, exc: RateLimitError) -> JSONResponse:
        corr_id = correlation_id_ctx.get() or "unknown"
        return JSONResponse(
            status_code=exc.status_code,
            headers={"Retry-After": str(exc.retry_after)},
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "correlation_id": corr_id,
                    "details": [],
                }
            },
        )

    @app.exception_handler(AppError)
    async def handle_app_error(_request: Request, exc: AppError) -> JSONResponse:
        corr_id = correlation_id_ctx.get() or "unknown"
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "correlation_id": corr_id,
                    "details": exc.details,
                }
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        corr_id = correlation_id_ctx.get() or "unknown"
        details = []
        for err in exc.errors()[:20]:
            loc = ".".join(str(part) for part in err.get("loc", []) if part != "body")
            details.append({"field": loc or None, "message": err.get("msg", "Invalid input.")})
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Input validation failed.",
                    "correlation_id": corr_id,
                    "details": details,
                }
            },
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        corr_id = correlation_id_ctx.get() or "unknown"
        logger.exception("Unhandled error [%s] on %s %s", corr_id, request.method, request.url.path, exc_info=exc)
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_SERVER_ERROR",
                    "message": "An unexpected internal error occurred.",
                    "correlation_id": corr_id,
                    "details": [],
                }
            },
        )

    app.include_router(api_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()
