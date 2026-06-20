"""
Score Aggregator

Combines all 5 stage scores using adaptive Bayesian fusion,
applies hard overrides, and produces the final verdict.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import (
    ContentResult, EnsembleResult, IOC, LLMResult,
    PipelineStages, URLIntelResult, VisualResult,
    Verdict,
)

logger = get_logger(__name__)
settings = get_settings()


@dataclass
class AggregatedResult:
    verdict: Verdict
    risk_score: float
    confidence: float
    attack_type: str | None
    targeted_brand: str | None
    iocs: list[IOC]
    stages_completed: list[str]


def _verdict_from_score(score: float) -> Verdict:
    if score < settings.THRESHOLD_SAFE:
        return "SAFE"
    if score < settings.THRESHOLD_LOW_RISK:
        return "LOW_RISK"
    if score < settings.THRESHOLD_SUSPICIOUS:
        return "SUSPICIOUS"
    if score < settings.THRESHOLD_LIKELY_PHISHING:
        return "LIKELY_PHISHING"
    return "PHISHING"


def _compute_confidence(
    stage_scores: list[float],
    stage_weights: list[float],
    final_score: float,
) -> float:
    """
    Confidence is higher when:
    1. More stages agree on the verdict direction
    2. Score is far from the decision boundary (~50)
    3. Multiple stages are available
    """
    if not stage_scores:
        return 0.0

    n_stages = len(stage_scores)
    stages_above_50 = sum(1 for s in stage_scores if s > 50)
    stages_below_50 = n_stages - stages_above_50

    # Agreement ratio (0-1)
    agreement = max(stages_above_50, stages_below_50) / n_stages

    # Distance from boundary (0-1)
    boundary_distance = abs(final_score - 50) / 50

    # Coverage bonus (more stages = more confident)
    coverage = min(n_stages / 3, 1.0)

    confidence = (agreement * 0.4 + boundary_distance * 0.4 + coverage * 0.2)
    return round(min(confidence, 1.0), 3)


def _extract_iocs(
    url: str,
    url_intel: URLIntelResult | None,
    content: ContentResult | None,
) -> list[IOC]:
    """Extract Indicators of Compromise from scan results."""
    iocs: list[IOC] = []
    seen = set()

    def _add(ioc_type: str, value: str, context: str) -> None:
        key = f"{ioc_type}:{value}"
        if key not in seen:
            seen.add(key)
            iocs.append(IOC(type=ioc_type, value=value, context=context))

    # The scanned URL itself (if flagged)
    _add("url", url, "Submitted URL")

    # Redirect chain destinations
    if url_intel and url_intel.redirect_chain:
        for hop in url_intel.redirect_chain[1:]:
            _add("url", hop, "Redirect chain destination")

    # IP addresses from DNS
    if url_intel and url_intel.domain_info and url_intel.domain_info.dns_a_records:
        for ip in url_intel.domain_info.dns_a_records[:3]:
            _add("ip", ip, "DNS A record for scanned domain")

    # External form submission targets
    if content and content.form_submits_externally:
        for sig in content.signals:
            if sig.name == "external_form_submit" and isinstance(sig.value, list):
                for action_url in sig.value:
                    _add("url", action_url, "Form credentials submitted here")

    return iocs


def aggregate(
    url: str,
    url_intel: URLIntelResult | None,
    content: ContentResult | None,
    visual: VisualResult | None,
    llm: LLMResult | None,
    ensemble: EnsembleResult | None,
) -> AggregatedResult:
    """
    Aggregate all stage results into a final risk assessment.
    Uses adaptive weighting — stages that are unavailable have their
    weight redistributed to available stages.
    """

    # ── Collect available stages ──────────────────────────────────────
    stage_data: list[tuple[str, float, float]] = []  # (name, score, base_weight)
    stages_completed: list[str] = []

    if url_intel and url_intel.score is not None:
        stage_data.append(("url_intel", url_intel.score, settings.WEIGHT_URL_INTEL))
        stages_completed.append("url_intel")

    if content and content.available:
        stage_data.append(("content", content.score, settings.WEIGHT_CONTENT))
        stages_completed.append("content")

    if visual and visual.available:
        stage_data.append(("visual", visual.score, settings.WEIGHT_VISUAL))
        stages_completed.append("visual")

    if llm and llm.available:
        stage_data.append(("llm", llm.score, settings.WEIGHT_LLM))
        stages_completed.append("llm")

    if ensemble and ensemble.available:
        stage_data.append(("ensemble", ensemble.score, settings.WEIGHT_ML))
        stages_completed.append("ensemble")

    if not stage_data:
        logger.warning("aggregator_no_stages", url=url)
        return AggregatedResult(
            verdict="SUSPICIOUS",
            risk_score=50.0,
            confidence=0.0,
            attack_type=None,
            targeted_brand=None,
            iocs=_extract_iocs(url, url_intel, content),
            stages_completed=[],
        )

    # ── Normalize weights (redistribute unavailable stage weights) ────
    total_weight = sum(w for _, _, w in stage_data)
    normalized: list[tuple[str, float, float]] = [
        (name, score, w / total_weight) for name, score, w in stage_data
    ]

    # ── Weighted average ──────────────────────────────────────────────
    base_score = sum(score * weight for _, score, weight in normalized)

    # ── Hard overrides — authoritative external signals ───────────────
    override_score = base_score

    # Definitive threat intel
    if url_intel and url_intel.threat_intel:
        ti = url_intel.threat_intel
        if ti.has_definitive_malicious:
            override_score = max(override_score, 90.0)
            logger.info("hard_override_ti", url=url, score=override_score)

        if ti.virustotal:
            if ti.virustotal.malicious >= 10:
                override_score = max(override_score, 88.0)
            elif ti.virustotal.malicious >= 5:
                override_score = max(override_score, 80.0)

    # Homoglyph attack
    if url_intel and url_intel.homoglyph_detected:
        override_score = max(override_score, 80.0)

    # Visual template match with high confidence
    if visual and visual.template_match and visual.template_confidence > 0.7:
        override_score = max(override_score, 75.0)

    # Credential form submitting externally (most dangerous content signal)
    if content and content.form_submits_externally and content.has_password_field:
        override_score = max(override_score, 80.0)

    # Cloaking
    if content and content.cloaking_detected:
        override_score = max(override_score, 70.0)

    # New domain + login form
    if url_intel and url_intel.domain_info:
        di = url_intel.domain_info
        if di.age_days is not None and di.age_days < 7:
            if content and (content.has_login_form or content.has_password_field):
                override_score = max(override_score, 72.0)
            else:
                override_score = max(override_score, 50.0)  # at least suspicious

    # LLM high confidence + high score
    if llm and llm.available and llm.confidence == "high" and llm.score >= 85:
        override_score = max(override_score, llm.score * 0.95)

    final_score = round(min(override_score, 100.0), 2)

    # ── Verdict ───────────────────────────────────────────────────────
    verdict = _verdict_from_score(final_score)

    # ── Confidence ────────────────────────────────────────────────────
    stage_scores = [score for _, score, _ in stage_data]
    stage_weights = [w for _, _, w in normalized]
    confidence = _compute_confidence(stage_scores, stage_weights, final_score)

    # ── Attack type / targeted brand ──────────────────────────────────
    attack_type: str | None = None
    targeted_brand: str | None = None

    if llm and llm.available and llm.attack_type and llm.attack_type != "none":
        attack_type = llm.attack_type
        targeted_brand = llm.targeted_brand
    elif url_intel and url_intel.typosquat_target:
        attack_type = "brand_impersonation"
        targeted_brand = url_intel.typosquat_target
    elif url_intel and url_intel.homoglyph_detected:
        attack_type = "homoglyph_attack"
    elif content and content.has_password_field and content.form_submits_externally:
        attack_type = "credential_harvesting"
    elif visual and visual.template_match:
        attack_type = "brand_impersonation"
        targeted_brand = visual.brand_detected

    # ── IOCs ──────────────────────────────────────────────────────────
    iocs = _extract_iocs(url, url_intel, content)

    logger.info(
        "aggregation_complete",
        url=url,
        final_score=final_score,
        verdict=verdict,
        confidence=confidence,
        stages=stages_completed,
        override_applied=override_score != base_score,
    )

    return AggregatedResult(
        verdict=verdict,
        risk_score=final_score,
        confidence=confidence,
        attack_type=attack_type,
        targeted_brand=targeted_brand,
        iocs=iocs,
        stages_completed=stages_completed,
    )
