from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

_DEFAULT_DEV_SECRET = "dev-insecure-secret-change-in-production-32bytes"


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: str = "development"
    app_name: str = "AI Compliance & Regulatory Auditor"
    app_slug: str = "ai-compliance-auditor"
    app_version: str = "1.1.0"
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    database_url: str = "sqlite+aiosqlite:///./ai_compliance_auditor.db"
    auto_create_tables: bool = True
    seed_demo_data: bool = False

    llm_default_provider: Literal["mock", "ollama", "gemini"] = "mock"
    llm_fallback_providers: str = "ollama,gemini,mock"
    ollama_base_url: str = "http://localhost:11434"
    ollama_default_model: str = "llama-3.1-8b-instruct"
    gemini_api_key: str = ""
    gemini_default_model: str = "gemini-2.5-flash"
    llm_redact_pii_for_cloud: bool = True
    embedding_provider: Literal["deterministic", "ollama"] = "deterministic"
    embedding_dimensions: int = 384

    auth_secret_key: str = _DEFAULT_DEV_SECRET
    bundle_signing_key: str = ""
    workforce_handoff_signing_secret: str = ""
    data_governance_handoff_url: str = ""
    allow_private_handoff_targets: bool = False
    handoff_replay_window_seconds: int = 300
    auth_require_token: bool = False
    enforce_separation_of_duties: bool = False
    dsar_default_sla_days: int = 30

    rate_limit_enabled: bool = True
    rate_limit_requests_per_minute: int = 120
    otel_enabled: bool = False
    otel_service_name: str = "ai-compliance-auditor"
    task_execution_mode: Literal["inline", "celery"] = "inline"
    redis_url: str = "redis://redis:6379/0"
    allow_private_url_probes: bool = False

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def llm_fallback_list(self) -> list[str]:
        return [p.strip().lower() for p in self.llm_fallback_providers.split(",") if p.strip()]

    @property
    def effective_signing_key(self) -> str:
        return self.bundle_signing_key.strip() or self.auth_secret_key

    @property
    def effective_workforce_signing_secret(self) -> str:
        return self.workforce_handoff_signing_secret.strip() or self.effective_signing_key


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()


def clear_settings_cache() -> None:
    """Clear cached settings for deterministic test overrides."""
    get_settings.cache_clear()


def validate_production_security(settings: Settings) -> None:
    """Fail fast at startup if insecure defaults remain active in production."""
    if settings.app_env.strip().lower() != "production":
        return

    errors: list[str] = []
    if settings.auth_secret_key == _DEFAULT_DEV_SECRET or len(settings.auth_secret_key) < 32:
        errors.append(
            "AUTH_SECRET_KEY must be overridden with a unique >=32-byte secret in production."
        )
    if "*" in settings.cors_origin_list:
        errors.append("CORS_ORIGINS must not contain wildcard '*' in production.")
    if errors:
        raise RuntimeError("Production security validation failed: " + " | ".join(errors))
