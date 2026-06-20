"""
Full 115-feature pipeline.
Combines URL, domain, content, visual, and threat intelligence features.
Used by the ML ensemble at inference time to build the feature vector.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import numpy as np

# Allow import from both the ml/ tree and the backend tree
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from ml.features.url_features import FEATURE_NAMES as URL_FEATURE_NAMES, extract_url_features

if TYPE_CHECKING:
    from backend.app.schemas.scan import (
        ContentResult, LLMResult, URLIntelResult, VisualResult,
    )

# ── Feature name registry ──────────────────────────────────────────────────────

DOMAIN_FEATURE_NAMES = [
    "domain_age_days_log",        # log1p of age
    "is_newly_registered_30d",
    "is_newly_registered_7d",
    "has_mx_records",
    "has_spf",
    "has_dmarc",
    "ssl_days_valid_log",
    "ssl_is_wildcard",
    "ssl_valid",
    "in_tranco_top_1m",
    "dns_a_record_count",
    "redirect_chain_length",
    "is_url_shortener_expanded",
    "homoglyph_detected",
    "typosquat_confirmed",
]

CONTENT_FEATURE_NAMES = [
    "content_available",
    "has_login_form",
    "has_password_field",
    "has_payment_field",
    "form_submits_externally",
    "iframe_count_log",
    "external_script_count_log",
    "obfuscated_script_count",
    "cloaking_detected",
    "brand_keyword_count",
    "missing_legal_links",
]

VISUAL_FEATURE_NAMES = [
    "visual_available",
    "brand_detected_visual",
    "brand_confidence",
    "template_match_confidence",
    "fake_security_indicators",
]

THREAT_FEATURE_NAMES = [
    "vt_malicious_count_log",
    "vt_suspicious_count_log",
    "vt_detection_ratio",
    "gsb_flagged",
    "openphish_listed",
    "urlhaus_listed",
    "abuseipdb_score_norm",
]

LLM_FEATURE_NAMES = [
    "llm_available",
    "llm_phishing_score",
    "llm_confidence_encoded",
    "llm_attack_type_is_brand",
    "llm_attack_type_is_cred",
]

ALL_FEATURE_NAMES = (
    URL_FEATURE_NAMES
    + DOMAIN_FEATURE_NAMES
    + CONTENT_FEATURE_NAMES
    + VISUAL_FEATURE_NAMES
    + THREAT_FEATURE_NAMES
    + LLM_FEATURE_NAMES
)

assert len(ALL_FEATURE_NAMES) == 76, (
    f"Expected 76 features, got {len(ALL_FEATURE_NAMES)}. "
    f"URL={len(URL_FEATURE_NAMES)} Domain={len(DOMAIN_FEATURE_NAMES)} "
    f"Content={len(CONTENT_FEATURE_NAMES)} Visual={len(VISUAL_FEATURE_NAMES)} "
    f"Threat={len(THREAT_FEATURE_NAMES)} LLM={len(LLM_FEATURE_NAMES)}"
)


def _domain_features(url_intel: "URLIntelResult | None") -> list[float]:
    if url_intel is None:
        return [0.0] * len(DOMAIN_FEATURE_NAMES)

    di = url_intel.domain_info
    ti = url_intel.threat_intel

    age_days = di.age_days if di else None
    ssl_days = di.ssl_days_valid if di else None

    return [
        float(np.log1p(age_days)) if age_days is not None else 0.0,
        1.0 if (age_days is not None and age_days < 30) else 0.0,
        1.0 if (age_days is not None and age_days < 7) else 0.0,
        1.0 if (di and di.has_mx) else 0.0,
        1.0 if (di and di.has_spf) else 0.0,
        1.0 if (di and di.has_dmarc) else 0.0,
        float(np.log1p(ssl_days)) if ssl_days is not None else 0.0,
        1.0 if (di and di.ssl_is_wildcard) else 0.0,
        1.0 if (ssl_days is not None and ssl_days > 0) else 0.0,
        1.0 if (di and di.in_tranco_top_1m) else 0.0,
        float(len(di.dns_a_records)) if di else 0.0,
        float(len(url_intel.redirect_chain)),
        1.0 if url_intel.is_url_shortener else 0.0,
        1.0 if url_intel.homoglyph_detected else 0.0,
        1.0 if url_intel.typosquat_target else 0.0,
    ]


def _content_features(content: "ContentResult | None") -> list[float]:
    if content is None or not content.available:
        return [0.0] * len(CONTENT_FEATURE_NAMES)
    return [
        1.0,
        1.0 if content.has_login_form else 0.0,
        1.0 if content.has_password_field else 0.0,
        1.0 if content.has_payment_field else 0.0,
        1.0 if content.form_submits_externally else 0.0,
        float(np.log1p(content.iframe_count)),
        float(np.log1p(content.external_script_count)),
        float(min(content.obfuscated_scripts, 5)),
        1.0 if content.cloaking_detected else 0.0,
        float(min(len(content.brand_keywords), 5)),
        1.0 if (content.has_login_form and not any(
            s.name == "legal_links" for s in (content.signals or [])
        )) else 0.0,
    ]


def _visual_features(visual: "VisualResult | None") -> list[float]:
    if visual is None or not visual.available:
        return [0.0] * len(VISUAL_FEATURE_NAMES)
    return [
        1.0,
        1.0 if visual.brand_detected else 0.0,
        float(visual.brand_confidence),
        float(visual.template_confidence),
        1.0 if visual.fake_security_indicators else 0.0,
    ]


def _threat_features(url_intel: "URLIntelResult | None") -> list[float]:
    if url_intel is None or url_intel.threat_intel is None:
        return [0.0] * len(THREAT_FEATURE_NAMES)
    ti = url_intel.threat_intel
    vt = ti.virustotal
    gsb = ti.google_safe_browsing
    return [
        float(np.log1p(vt.malicious)) if vt else 0.0,
        float(np.log1p(vt.suspicious)) if vt else 0.0,
        float(vt.detection_ratio) if vt else 0.0,
        1.0 if (gsb and not gsb.is_safe) else 0.0,
        1.0 if (ti.openphish and ti.openphish.listed) else 0.0,
        1.0 if (ti.urlhaus and ti.urlhaus.listed) else 0.0,
        float(ti.abuseipdb.abuse_score / 100.0) if ti.abuseipdb else 0.0,
    ]


def _llm_features(llm: "LLMResult | None") -> list[float]:
    if llm is None or not llm.available:
        return [0.0] * len(LLM_FEATURE_NAMES)
    confidence_map = {"low": 0.33, "medium": 0.67, "high": 1.0}
    brand_attacks = {"brand_impersonation", "oauth_phishing", "spear_phishing"}
    cred_attacks = {"credential_harvesting", "banking_scam", "crypto_scam"}
    return [
        1.0,
        float(llm.score / 100.0),
        float(confidence_map.get(llm.confidence, 0.33)),
        1.0 if llm.attack_type in brand_attacks else 0.0,
        1.0 if llm.attack_type in cred_attacks else 0.0,
    ]


def build_feature_vector(
    url: str,
    url_intel: "URLIntelResult | None" = None,
    content: "ContentResult | None" = None,
    visual: "VisualResult | None" = None,
    llm: "LLMResult | None" = None,
) -> tuple[np.ndarray, list[str]]:
    """
    Build the complete 76-feature vector for the ML ensemble.
    """
    url_feats, _ = extract_url_features(url)
    dom_feats = _domain_features(url_intel)
    con_feats = _content_features(content)
    vis_feats = _visual_features(visual)
    thr_feats = _threat_features(url_intel)
    llm_feats = _llm_features(llm)

    all_feats = url_feats + dom_feats + con_feats + vis_feats + thr_feats + llm_feats
    return np.array(all_feats, dtype=np.float32), ALL_FEATURE_NAMES
