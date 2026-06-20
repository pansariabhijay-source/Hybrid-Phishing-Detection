"""
Stage 4 — LLM Security Analysis

Uses Claude (primary) or GPT-4o (fallback) as a phishing analyst.
The LLM receives all gathered context and returns structured analysis:
phishing probability, attack type, targeted brand, key indicators,
and chain-of-thought reasoning.
"""
from __future__ import annotations

import json
import re
from time import perf_counter
from typing import Any

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import ContentResult, LLMResult, URLIntelResult, VisualResult

logger = get_logger(__name__)
settings = get_settings()

SYSTEM_PROMPT = """You are a senior threat intelligence analyst at a cybersecurity firm.
Your expertise is detecting phishing attacks, brand impersonation, credential harvesting,
and social engineering campaigns.

You will be given information about a URL that has been submitted for security analysis.
Your job is to assess whether this URL is part of a phishing attack.

Analyze ALL provided signals carefully. Be a skeptic — legitimate sites rarely need to:
- Mimic well-known brands
- Collect credentials on newly registered domains
- Submit forms to external servers
- Use obfuscated JavaScript
- Claim to be services they are not

Respond ONLY with valid JSON in exactly this schema:
{
  "phishing_probability": <float 0.0 to 1.0>,
  "attack_type": <one of: "brand_impersonation" | "credential_harvesting" | "banking_scam" |
                  "crypto_scam" | "oauth_phishing" | "spear_phishing" | "malware_delivery" |
                  "fake_store" | "advance_fee" | "sms_phishing_target" | "none" | "unknown">,
  "targeted_brand": <brand name or null>,
  "confidence": <one of: "low" | "medium" | "high">,
  "key_indicators": [<list of specific, concrete reasons — max 8>],
  "reasoning": <2-4 sentence analyst chain-of-thought explaining your verdict>
}

Be precise and specific in key_indicators. Bad: "suspicious URL".
Good: "Domain registered 2 days ago, submits password to api.evil.xyz instead of paypal.com"."""


def _build_analysis_context(
    url: str,
    url_intel: URLIntelResult | None,
    content: ContentResult | None,
    visual: VisualResult | None,
) -> str:
    """Build structured context block for the LLM prompt."""
    parts: list[str] = [f"TARGET URL: {url}"]

    # URL intelligence
    if url_intel:
        di = url_intel.domain_info
        parts.append("\n=== URL INTELLIGENCE ===")
        if di:
            if di.age_days is not None:
                parts.append(f"Domain age: {di.age_days} days")
            if di.registrar:
                parts.append(f"Registrar: {di.registrar}")
            if di.country:
                parts.append(f"Registration country: {di.country}")
            if di.ssl_issuer:
                parts.append(f"SSL issuer: {di.ssl_issuer}")
            if di.ssl_days_valid is not None:
                parts.append(f"SSL valid for: {di.ssl_days_valid} days")
            parts.append(f"Has MX records: {di.has_mx}")
            parts.append(f"Has SPF: {di.has_spf}")
            parts.append(f"Has DMARC: {di.has_dmarc}")
            parts.append(f"In Tranco top 1M: {di.in_tranco_top_1m}")

        if url_intel.typosquat_target:
            parts.append(f"ALERT: Typosquatting detected — targeting '{url_intel.typosquat_target}'")
        if url_intel.homoglyph_detected:
            parts.append("ALERT: Homoglyph/Unicode attack detected")
        if url_intel.is_url_shortener:
            parts.append(f"URL shortener — final destination: {url_intel.final_url}")
        if len(url_intel.redirect_chain) > 2:
            parts.append(f"Redirect chain ({len(url_intel.redirect_chain)} hops): {' → '.join(url_intel.redirect_chain[:5])}")

        # Threat intel
        ti = url_intel.threat_intel
        if ti:
            parts.append("\n=== THREAT INTELLIGENCE ===")
            if ti.virustotal:
                vt = ti.virustotal
                parts.append(f"VirusTotal: {vt.malicious} malicious, {vt.suspicious} suspicious")
                if vt.engines_flagging:
                    parts.append(f"Flagging engines: {', '.join(vt.engines_flagging[:5])}")
            if ti.google_safe_browsing:
                gsb = ti.google_safe_browsing
                status = "SAFE" if gsb.is_safe else f"DANGEROUS ({gsb.threat_type})"
                parts.append(f"Google Safe Browsing: {status}")
            if ti.openphish and ti.openphish.listed:
                parts.append("OpenPhish: LISTED as active phishing URL")
            if ti.urlhaus and ti.urlhaus.listed:
                parts.append(f"URLHaus: LISTED — {ti.urlhaus.threat or 'malware distribution'}")
            if ti.abuseipdb and ti.abuseipdb.abuse_score > 0:
                parts.append(f"AbuseIPDB: abuse score {ti.abuseipdb.abuse_score}/100")

        # URL structure signals
        suspicious_signals = [s for s in (url_intel.signals or []) if s.is_suspicious]
        if suspicious_signals:
            parts.append("\n=== URL STRUCTURE SIGNALS ===")
            for sig in suspicious_signals[:8]:
                parts.append(f"• {sig.description}")

    # Content intelligence
    if content and content.available:
        parts.append("\n=== PAGE CONTENT ANALYSIS ===")
        if content.title:
            parts.append(f"Page title: \"{content.title}\"")
        parts.append(f"Has login form: {content.has_login_form}")
        parts.append(f"Has password field: {content.has_password_field}")
        parts.append(f"Has payment/financial field: {content.has_payment_field}")
        parts.append(f"Form submits to external server: {content.form_submits_externally}")
        parts.append(f"External script count: {content.external_script_count}")
        parts.append(f"Obfuscated scripts: {content.obfuscated_scripts}")
        parts.append(f"iFrame count: {content.iframe_count}")
        parts.append(f"Cloaking detected: {content.cloaking_detected}")
        if content.brand_keywords:
            parts.append(f"Brand keywords in page: {', '.join(content.brand_keywords)}")

    # Visual intelligence
    if visual and visual.available:
        parts.append("\n=== VISUAL ANALYSIS ===")
        if visual.brand_detected:
            parts.append(f"Brand detected in screenshot: {visual.brand_detected} (confidence: {visual.brand_confidence:.0%})")
        if visual.template_match:
            parts.append(f"Phishing template match: {visual.template_match} (confidence: {visual.template_confidence:.0%})")
        if visual.fake_security_indicators:
            parts.append("Fake security indicators/seals detected in screenshot")
        if visual.ocr_text:
            # Truncate OCR text to avoid token overflow
            ocr_preview = visual.ocr_text[:1500].replace("\n", " ")
            parts.append(f"Screenshot OCR text (excerpt): {ocr_preview}")

    return "\n".join(parts)


async def _call_anthropic(context: str) -> dict[str, Any] | None:
    """Call Anthropic Claude API."""
    try:
        import anthropic
    except ImportError:
        return None

    if not settings.ANTHROPIC_API_KEY:
        return None

    try:
        client = anthropic.AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY)

        # Try primary model, fallback to faster model
        for model in [settings.LLM_PRIMARY_MODEL, settings.LLM_FALLBACK_MODEL]:
            try:
                msg = await client.messages.create(
                    model=model,
                    max_tokens=settings.LLM_MAX_TOKENS,
                    temperature=settings.LLM_TEMPERATURE,
                    system=SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": context}],
                )
                raw = msg.content[0].text.strip()
                # Extract JSON if wrapped in markdown
                json_match = re.search(r"\{[\s\S]*\}", raw)
                if json_match:
                    return json.loads(json_match.group()), model
                return json.loads(raw), model
            except Exception as exc:
                logger.warning("llm_model_failed", model=model, error=str(exc))
                continue

    except Exception as exc:
        logger.error("anthropic_api_error", error=str(exc))
    return None


async def _call_openai(context: str) -> dict[str, Any] | None:
    """Fallback: Call OpenAI GPT-4o."""
    try:
        from openai import AsyncOpenAI
    except ImportError:
        return None

    if not settings.OPENAI_API_KEY:
        return None

    try:
        client = AsyncOpenAI(api_key=settings.OPENAI_API_KEY)
        resp = await client.chat.completions.create(
            model="gpt-4o",
            temperature=0,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": context},
            ],
        )
        raw = resp.choices[0].message.content or "{}"
        return json.loads(raw), "gpt-4o"
    except Exception as exc:
        logger.error("openai_api_error", error=str(exc))
    return None


def _parse_llm_response(result: dict[str, Any]) -> tuple[float, str, str | None, str, list[str], str | None]:
    """Parse and validate LLM response."""
    prob = float(result.get("phishing_probability", 0.5))
    prob = max(0.0, min(1.0, prob))

    attack_type = result.get("attack_type", "unknown")
    targeted_brand = result.get("targeted_brand")
    confidence = result.get("confidence", "low")
    if confidence not in ("low", "medium", "high"):
        confidence = "low"

    key_indicators = result.get("key_indicators", [])
    if not isinstance(key_indicators, list):
        key_indicators = []
    key_indicators = [str(i) for i in key_indicators[:8]]

    reasoning = result.get("reasoning")

    return prob * 100, attack_type, targeted_brand, confidence, key_indicators, reasoning


# ── Main stage function ───────────────────────────────────────────────────────

async def run(
    url: str,
    url_intel: URLIntelResult | None = None,
    content: ContentResult | None = None,
    visual: VisualResult | None = None,
) -> LLMResult:
    t_start = perf_counter()

    if not settings.llm_available:
        return LLMResult(
            score=50.0,
            available=False,
            duration_ms=int((perf_counter() - t_start) * 1000),
        )

    context = _build_analysis_context(url, url_intel, content, visual)

    # Try Anthropic first, then OpenAI
    llm_result = None
    model_used = None

    try:
        response = await _call_anthropic(context)
        if response:
            llm_result, model_used = response
        else:
            response = await _call_openai(context)
            if response:
                llm_result, model_used = response
    except Exception as exc:
        logger.error("stage4_llm_error", url=url, error=str(exc))

    if not llm_result:
        return LLMResult(
            score=50.0,
            available=False,
            duration_ms=int((perf_counter() - t_start) * 1000),
        )

    score, attack_type, targeted_brand, confidence, key_indicators, reasoning = \
        _parse_llm_response(llm_result)

    duration_ms = int((perf_counter() - t_start) * 1000)
    logger.info(
        "stage4_complete",
        url=url, score=score, attack_type=attack_type,
        model=model_used, duration_ms=duration_ms
    )

    return LLMResult(
        score=round(score, 2),
        available=True,
        attack_type=attack_type,
        targeted_brand=targeted_brand,
        confidence=confidence,
        key_indicators=key_indicators,
        reasoning=reasoning,
        model_used=model_used,
        duration_ms=duration_ms,
    )
