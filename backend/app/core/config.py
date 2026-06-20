from __future__ import annotations

import os
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ──────────────────────────────────────────────────────
    APP_NAME: str = "PhishGuard v2"
    APP_VERSION: str = "2.0.0"
    ENVIRONMENT: Literal["development", "staging", "production"] = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # ── Server ───────────────────────────────────────────────────────────
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    WORKERS: int = 1

    # ── Database ─────────────────────────────────────────────────────────
    DATABASE_URL: str = "sqlite+aiosqlite:///./phishguard.db"
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20
    DB_ECHO: bool = False

    # ── Redis ────────────────────────────────────────────────────────────
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_ENABLED: bool = False          # gracefully disabled if Redis not running

    # ── Security ─────────────────────────────────────────────────────────
    SECRET_KEY: str = "change-me-in-production-use-secrets-manager"
    API_KEY_ENABLED: bool = False        # set True in production
    ALLOWED_API_KEYS: list[str] = Field(default_factory=list)
    ALLOWED_ORIGINS: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])
    RATE_LIMIT_PER_MINUTE: int = 30
    RATE_LIMIT_BURST: int = 10

    # ── Threat Intelligence APIs ──────────────────────────────────────────
    VIRUSTOTAL_API_KEY: str = Field(default="", env="VIRUSTOTAL_API_KEY")
    GOOGLE_SAFE_BROWSING_KEY: str = Field(default="", env="GOOGLE_SAFE_BROWSING_KEY")
    ABUSEIPDB_API_KEY: str = Field(default="", env="ABUSEIPDB_API_KEY")
    ALIENVAULT_OTX_KEY: str = Field(default="", env="ALIENVAULT_OTX_KEY")
    URLSCAN_IO_KEY: str = Field(default="", env="URLSCAN_IO_KEY")

    # ── LLM ──────────────────────────────────────────────────────────────
    ANTHROPIC_API_KEY: str = Field(default="", env="ANTHROPIC_API_KEY")
    OPENAI_API_KEY: str = Field(default="", env="OPENAI_API_KEY")
    LLM_PRIMARY_MODEL: str = "claude-opus-4-8"
    LLM_FALLBACK_MODEL: str = "claude-sonnet-4-6"
    LLM_MAX_TOKENS: int = 1024
    LLM_TEMPERATURE: float = 0.0           # deterministic security analysis
    LLM_ENABLED: bool = True

    # ── ML Model ─────────────────────────────────────────────────────────
    ML_MODEL_PATH: str = "../ml/models/ensemble.pkl"
    ML_ENABLED: bool = True

    # ── Pipeline ─────────────────────────────────────────────────────────
    STAGE1_ENABLED: bool = True
    STAGE2_ENABLED: bool = True
    STAGE3_ENABLED: bool = True           # Playwright (set False if not installed)
    STAGE4_ENABLED: bool = True           # LLM (set False if no API key)
    STAGE5_ENABLED: bool = True           # ML ensemble

    # ── Timeouts (seconds) ───────────────────────────────────────────────
    FETCH_TIMEOUT: float = 12.0
    DNS_TIMEOUT: float = 3.0
    SSL_TIMEOUT: float = 5.0
    WHOIS_TIMEOUT: float = 8.0
    VT_TIMEOUT: float = 10.0
    GSB_TIMEOUT: float = 8.0
    URLHAUS_TIMEOUT: float = 6.0
    ABUSEIPDB_TIMEOUT: float = 6.0
    PLAYWRIGHT_TIMEOUT: float = 15.0
    LLM_TIMEOUT: float = 30.0
    PIPELINE_TIMEOUT: float = 60.0       # total per scan

    # ── Cache TTLs (seconds) ─────────────────────────────────────────────
    CACHE_SCAN_TTL: int = 300
    CACHE_VT_TTL: int = 3600
    CACHE_GSB_TTL: int = 600
    CACHE_DNS_TTL: int = 600
    CACHE_WHOIS_TTL: int = 86400
    CACHE_SSL_TTL: int = 3600
    CACHE_OPENPHISH_TTL: int = 3600
    CACHE_MAX_SIZE: int = 10000

    # ── Content Fetch ────────────────────────────────────────────────────
    MAX_RESPONSE_SIZE: int = 5_000_000   # 5MB
    MAX_REDIRECTS: int = 10
    USER_AGENT: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/125.0.0.0 Safari/537.36"
    )

    # ── Scoring Weights ───────────────────────────────────────────────────
    WEIGHT_URL_INTEL: float = 0.20
    WEIGHT_CONTENT: float = 0.15
    WEIGHT_VISUAL: float = 0.20
    WEIGHT_LLM: float = 0.25
    WEIGHT_ML: float = 0.20

    # ── Verdict Thresholds ────────────────────────────────────────────────
    THRESHOLD_SAFE: float = 20.0
    THRESHOLD_LOW_RISK: float = 40.0
    THRESHOLD_SUSPICIOUS: float = 60.0
    THRESHOLD_LIKELY_PHISHING: float = 75.0
    # >= 75 = PHISHING

    # ── History ───────────────────────────────────────────────────────────
    MAX_HISTORY_ENTRIES: int = 1000

    @field_validator("ALLOWED_API_KEYS", mode="before")
    @classmethod
    def parse_api_keys(cls, v: str | list) -> list[str]:
        if isinstance(v, str):
            return [k.strip() for k in v.split(",") if k.strip()]
        return v

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT == "production"

    @property
    def vt_available(self) -> bool:
        return bool(self.VIRUSTOTAL_API_KEY)

    @property
    def gsb_available(self) -> bool:
        return bool(self.GOOGLE_SAFE_BROWSING_KEY)

    @property
    def llm_available(self) -> bool:
        return self.LLM_ENABLED and bool(self.ANTHROPIC_API_KEY or self.OPENAI_API_KEY)


@lru_cache
def get_settings() -> Settings:
    return Settings()
