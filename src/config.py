"""Application configuration loaded via pydantic-settings."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Centralized configuration for Secure LLM Gateway."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Storage & Logging
    DATABASE_PATH: str = "data/gateway.db"
    EVAL_RESULTS_PATH: str = "eval/results.md"
    LOG_LEVEL: str = "INFO"

    # LLM Runtime Mode: auto (live if available, else mock), mock, or live
    LLM_MODE: Literal["auto", "mock", "live"] = "auto"

    # Local LLM (Ollama / vLLM OpenAI-compatible)
    LOCAL_LLM_BASE_URL: str = "http://localhost:11434/v1"
    LOCAL_LLM_API_KEY: str = "ollama"
    LOCAL_LLM_MODEL: str = "qwen2.5:7b-instruct"

    # Cloud LLM (OpenAI or compatible endpoint)
    CLOUD_LLM_BASE_URL: str = "https://api.openai.com/v1"
    CLOUD_LLM_API_KEY: str = ""
    CLOUD_LLM_MODEL: str = "gpt-4o-mini"

    # Security & Policy Controls
    BLOCK_CRITICAL_PII_TO_CLOUD: bool = True
    STRICT_CRITICAL_PII_ACTION: Literal["route_local", "block"] = "route_local"
    SHORT_PROMPT_CHAR_THRESHOLD: int = 80

    # Tenant Quotas
    DEFAULT_RATE_LIMIT_PER_MIN: int = 20
    DEFAULT_DAILY_BUDGET_USD: float = 5.0

    # Cost Estimation (USD per 1K tokens)
    CLOUD_INPUT_COST_PER_1K_USD: float = 0.0015
    CLOUD_OUTPUT_COST_PER_1K_USD: float = 0.0060

    # Network & UI
    LLM_TIMEOUT_SECONDS: float = 15.0
    LOCAL_PROBE_TIMEOUT_SECONDS: float = 0.35
    API_BASE_URL: str = "http://localhost:8000"

    @property
    def resolved_database_path(self) -> Path:
        """Resolve database path relative to PROJECT_ROOT when not absolute."""
        db_path = Path(self.DATABASE_PATH)
        if db_path.is_absolute():
            return db_path
        return PROJECT_ROOT / db_path

    @property
    def resolved_eval_results_path(self) -> Path:
        """Resolve evaluation report path relative to PROJECT_ROOT when not absolute."""
        eval_path = Path(self.EVAL_RESULTS_PATH)
        if eval_path.is_absolute():
            return eval_path
        return PROJECT_ROOT / eval_path


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
