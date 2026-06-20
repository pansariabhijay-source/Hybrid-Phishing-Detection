from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, HttpUrl, field_validator


# ── Request ──────────────────────────────────────────────────────────────────

class ScanMode(str):
    FAST = "fast"      # Stage 1 + Stage 5 only (~2s)
    FULL = "full"      # All stages except LLM (~8s)
    DEEP = "deep"      # All stages including LLM (~20s)


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048, description="URL to scan")
    mode: Literal["fast", "full", "deep"] = "full"
    follow_redirects: bool = True
    max_redirects: int = Field(default=10, ge=0, le=20)
    timeout_ms: int = Field(default=30000, ge=1000, le=120000)

    @field_validator("url")
    @classmethod
    def normalise_url(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("URL cannot be empty")
        if not v.startswith(("http://", "https://", "ftp://")):
            v = "https://" + v
        return v


# ── Threat Intelligence ───────────────────────────────────────────────────────

class VirusTotalResult(BaseModel):
    available: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    detection_ratio: float = 0.0
    permalink: str | None = None
    engines_flagging: list[str] = Field(default_factory=list)


class GoogleSafeBrowsingResult(BaseModel):
    available: bool
    is_safe: bool = True
    threat_type: str | None = None
    platform_type: str | None = None
    threat_entry_type: str | None = None


class OpenPhishResult(BaseModel):
    listed: bool
    last_seen: datetime | None = None


class URLHausResult(BaseModel):
    listed: bool
    threat: str | None = None
    url_status: str | None = None
    tags: list[str] = Field(default_factory=list)


class AbuseIPDBResult(BaseModel):
    available: bool
    abuse_score: int = 0
    country_code: str | None = None
    isp: str | None = None
    total_reports: int = 0


class ThreatIntelResult(BaseModel):
    virustotal: VirusTotalResult | None = None
    google_safe_browsing: GoogleSafeBrowsingResult | None = None
    openphish: OpenPhishResult | None = None
    urlhaus: URLHausResult | None = None
    abuseipdb: AbuseIPDBResult | None = None

    @property
    def has_definitive_malicious(self) -> bool:
        if self.google_safe_browsing and not self.google_safe_browsing.is_safe:
            return True
        if self.virustotal and self.virustotal.malicious >= 5:
            return True
        if self.openphish and self.openphish.listed:
            return True
        if self.urlhaus and self.urlhaus.listed:
            return True
        return False


# ── Domain Intelligence ───────────────────────────────────────────────────────

class DomainInfo(BaseModel):
    domain: str
    tld: str
    subdomain: str | None = None
    is_ip: bool = False
    age_days: int | None = None
    is_newly_registered: bool = False
    registrar: str | None = None
    country: str | None = None
    tld_phishing_rate: float | None = None
    ssl_issuer: str | None = None
    ssl_days_valid: int | None = None
    ssl_is_wildcard: bool = False
    dns_a_records: list[str] = Field(default_factory=list)
    has_mx: bool = False
    has_spf: bool = False
    has_dmarc: bool = False
    asn: str | None = None
    asn_reputation: str | None = None
    in_tranco_top_1m: bool = False


# ── Stage Results ─────────────────────────────────────────────────────────────

class StageSignal(BaseModel):
    name: str
    value: Any
    weight: float
    is_suspicious: bool
    description: str


class URLIntelResult(BaseModel):
    score: float
    signals: list[StageSignal] = Field(default_factory=list)
    domain_info: DomainInfo | None = None
    threat_intel: ThreatIntelResult | None = None
    typosquat_target: str | None = None
    homoglyph_detected: bool = False
    is_url_shortener: bool = False
    redirect_chain: list[str] = Field(default_factory=list)
    final_url: str | None = None
    duration_ms: int = 0


class ContentResult(BaseModel):
    score: float
    available: bool
    signals: list[StageSignal] = Field(default_factory=list)
    has_login_form: bool = False
    has_password_field: bool = False
    has_payment_field: bool = False
    form_submits_externally: bool = False
    iframe_count: int = 0
    external_script_count: int = 0
    obfuscated_scripts: int = 0
    brand_keywords: list[str] = Field(default_factory=list)
    title: str | None = None
    cloaking_detected: bool = False
    duration_ms: int = 0


class VisualResult(BaseModel):
    score: float
    available: bool
    screenshot_path: str | None = None
    ocr_text: str | None = None
    brand_detected: str | None = None
    brand_confidence: float = 0.0
    template_match: str | None = None
    template_confidence: float = 0.0
    fake_security_indicators: bool = False
    duration_ms: int = 0


class LLMResult(BaseModel):
    model_config = {"protected_namespaces": ()}

    score: float
    available: bool
    attack_type: str | None = None
    targeted_brand: str | None = None
    confidence: Literal["low", "medium", "high"] = "low"
    key_indicators: list[str] = Field(default_factory=list)
    reasoning: str | None = None
    model_used: str | None = None
    duration_ms: int = 0


class SHAPFeature(BaseModel):
    feature: str
    value: float
    shap_value: float
    impact: Literal["increases_risk", "decreases_risk"]


class EnsembleResult(BaseModel):
    model_config = {"protected_namespaces": ()}

    score: float
    available: bool
    model_probabilities: dict[str, float] = Field(default_factory=dict)
    top_shap_features: list[SHAPFeature] = Field(default_factory=list)
    feature_count: int = 0
    duration_ms: int = 0


class PipelineStages(BaseModel):
    url_intel: URLIntelResult | None = None
    content: ContentResult | None = None
    visual: VisualResult | None = None
    llm: LLMResult | None = None
    ensemble: EnsembleResult | None = None


# ── Final Scan Result ─────────────────────────────────────────────────────────

Verdict = Literal["SAFE", "LOW_RISK", "SUSPICIOUS", "LIKELY_PHISHING", "PHISHING"]


class IOC(BaseModel):
    type: Literal["domain", "ip", "url", "hash"]
    value: str
    context: str


class ScanResult(BaseModel):
    scan_id: UUID
    url: str
    final_url: str | None = None
    verdict: Verdict
    risk_score: float = Field(ge=0, le=100)
    confidence: float = Field(ge=0, le=1)
    attack_type: str | None = None
    targeted_brand: str | None = None
    stages: PipelineStages
    iocs: list[IOC] = Field(default_factory=list)
    stages_completed: list[str] = Field(default_factory=list)
    scan_duration_ms: int
    cached: bool = False
    timestamp: datetime

    class Config:
        json_encoders = {datetime: lambda v: v.isoformat()}


# ── History / List ─────────────────────────────────────────────────────────────

class ScanSummary(BaseModel):
    scan_id: UUID
    url: str
    verdict: Verdict
    risk_score: float
    attack_type: str | None = None
    targeted_brand: str | None = None
    scan_duration_ms: int
    timestamp: datetime


class HistoryResponse(BaseModel):
    items: list[ScanSummary]
    total: int
    page: int
    page_size: int


class StatsResponse(BaseModel):
    total_scans: int
    verdict_distribution: dict[str, int]
    top_attack_types: list[dict[str, Any]]
    top_targeted_brands: list[dict[str, Any]]
    avg_risk_score: float
    avg_scan_duration_ms: float
    cache_hit_rate: float
