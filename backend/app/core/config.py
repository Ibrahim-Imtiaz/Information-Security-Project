from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or local .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "IncidentFlow"
    app_env: str = "development"
    api_v1_prefix: str = "/api/v1"
    database_url: str = "sqlite:///./incidentflow.db"

    cors_origins: List[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )

    session_cookie_name: str = "incidentflow_session"
    session_ttl_minutes: int = 480
    cookie_secure: bool = False
    cookie_samesite: str = "lax"

    max_request_body_bytes: int = 1_048_576  # 1 MiB
    login_rate_limit_max: int = 10
    login_rate_limit_window_seconds: int = 300
    alert_rate_limit_max: int = 60
    alert_rate_limit_window_seconds: int = 60
    account_lockout_threshold: int = 5
    account_lockout_minutes: int = 15


@lru_cache
def get_settings() -> Settings:
    return Settings()
