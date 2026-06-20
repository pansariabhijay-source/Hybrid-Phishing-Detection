"""
Stage 2 — Content Intelligence

Fetches the page safely, parses HTML, extracts all phishing-relevant
signals: forms, scripts, brand indicators, cloaking attempts.
"""
from __future__ import annotations

import asyncio
import re
from time import perf_counter
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import ContentResult, StageSignal

logger = get_logger(__name__)
settings = get_settings()

# ── Brand keyword lists ───────────────────────────────────────────────────────

BRAND_KEYWORDS = {
    "microsoft", "office365", "outlook", "onedrive", "azure",
    "google", "gmail", "youtube", "drive",
    "apple", "icloud", "itunes",
    "paypal", "ebay", "amazon",
    "facebook", "instagram", "whatsapp",
    "netflix", "spotify",
    "chase", "bank of america", "wells fargo", "citibank", "barclays",
    "coinbase", "binance", "metamask", "blockchain", "crypto",
    "docusign", "dropbox",
    "irs", "social security", "medicare",
}

PAYMENT_FIELDS = {
    "cc", "card", "credit", "cardnumber", "ccnumber", "cvv", "cvc",
    "expiry", "expiration", "billing", "ssn", "sin", "social",
    "routing", "account",
}

OBFUSCATION_PATTERNS = [
    r"eval\s*\(",
    r"document\.write\s*\(",
    r"unescape\s*\(",
    r"atob\s*\(",
    r"fromCharCode",
    r"\\x[0-9a-fA-F]{2}",
    r"String\.fromCharCode",
    r"\\u00[0-9a-fA-F]{2}",
    r"function\s*\(\s*[_$]{3,}",   # heavily mangled names
]

_OBFUSCATION_RE = re.compile("|".join(OBFUSCATION_PATTERNS), re.IGNORECASE)


# ── Fetch ──────────────────────────────────────────────────────────────────────

async def _fetch_url(url: str) -> tuple[str | None, list[dict], str]:
    """
    Fetch URL with two different User-Agents to detect cloaking.
    Returns (html, redirect_history, final_url).
    """
    redirect_history: list[dict] = []
    html = None
    final_url = url

    async with httpx.AsyncClient(
        follow_redirects=True,
        max_redirects=settings.MAX_REDIRECTS,
        timeout=settings.FETCH_TIMEOUT,
        verify=False,
        headers={"User-Agent": settings.USER_AGENT},
        limits=httpx.Limits(max_connections=10),
    ) as client:
        try:
            resp = await client.get(url)
            for r in resp.history:
                redirect_history.append({"url": str(r.url), "status": r.status_code})
            final_url = str(resp.url)
            content_type = resp.headers.get("content-type", "")
            if "text" in content_type or "html" in content_type:
                raw = resp.content[:settings.MAX_RESPONSE_SIZE]
                html = raw.decode("utf-8", errors="replace")
        except Exception as exc:
            logger.debug("content_fetch_failed", url=url, error=str(exc))

    return html, redirect_history, final_url


async def _detect_cloaking(url: str, html_normal: str | None) -> bool:
    """Compare response for bot vs human UA — cloaking hides content from bots."""
    if html_normal is None:
        return False
    bot_ua = "Googlebot/2.1 (+http://www.google.com/bot.html)"
    async with httpx.AsyncClient(
        follow_redirects=True, timeout=5.0, verify=False,
        headers={"User-Agent": bot_ua},
    ) as client:
        try:
            resp = await client.get(url)
            bot_html = resp.text[:50000]
            # Significant size difference suggests cloaking
            ratio = len(bot_html) / max(len(html_normal[:50000]), 1)
            return ratio < 0.3 or ratio > 3.0
        except Exception:
            return False


# ── Parsing ────────────────────────────────────────────────────────────────────

def _analyse_forms(
    soup: BeautifulSoup, base_url: str
) -> tuple[bool, bool, bool, bool, list[str]]:
    """
    Returns:
      has_login_form, has_password_field, has_payment_field,
      form_submits_externally, [external_action_urls]
    """
    base_parsed = urlparse(base_url)
    base_host = f"{base_parsed.netloc}"

    has_login_form = False
    has_password = False
    has_payment = False
    submits_externally = False
    external_actions: list[str] = []

    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        method = (form.get("method") or "get").upper()

        # Absolute external action
        if action.startswith("http"):
            parsed_action = urlparse(action)
            if parsed_action.netloc and parsed_action.netloc != base_host:
                submits_externally = True
                external_actions.append(action)
        elif action.startswith("//"):
            submits_externally = True
            external_actions.append(action)

        inputs = form.find_all("input")
        for inp in inputs:
            itype = (inp.get("type") or "text").lower()
            iname = (inp.get("name") or inp.get("id") or "").lower()

            if itype == "password":
                has_password = True
                has_login_form = True
            if itype in ("email", "text") and any(
                k in iname for k in ["email", "user", "login", "id"]
            ):
                has_login_form = True
            if any(k in iname for k in PAYMENT_FIELDS):
                has_payment = True

    return has_login_form, has_password, has_payment, submits_externally, external_actions


def _analyse_scripts(soup: BeautifulSoup, base_host: str) -> tuple[int, int]:
    """Returns (external_script_count, obfuscated_script_count)."""
    external = 0
    obfuscated = 0
    for script in soup.find_all("script"):
        src = script.get("src", "")
        if src:
            parsed_src = urlparse(src)
            if parsed_src.netloc and parsed_src.netloc != base_host:
                external += 1
        else:
            content = script.get_text()
            if content and _OBFUSCATION_RE.search(content):
                obfuscated += 1
    return external, obfuscated


def _find_brand_indicators(soup: BeautifulSoup, url: str) -> list[str]:
    """Find brand keywords in page title, h1, meta description."""
    text_parts = []
    title_tag = soup.find("title")
    if title_tag:
        text_parts.append(title_tag.get_text())
    for h1 in soup.find_all("h1"):
        text_parts.append(h1.get_text())
    meta_desc = soup.find("meta", attrs={"name": "description"})
    if meta_desc:
        text_parts.append(meta_desc.get("content", ""))
    all_text = " ".join(text_parts).lower()
    return [b for b in BRAND_KEYWORDS if b in all_text]


def _score_signals(signals: list[StageSignal]) -> float:
    """Weighted score from signals (0–100)."""
    if not signals:
        return 0.0
    weighted_sum = sum(s.weight * (100 if s.is_suspicious else 0) for s in signals)
    total_weight = sum(s.weight for s in signals)
    return min(weighted_sum / total_weight, 100.0) if total_weight > 0 else 0.0


# ── Main stage function ───────────────────────────────────────────────────────

async def run(url: str) -> ContentResult:
    t_start = perf_counter()
    signals: list[StageSignal] = []

    html, redirect_history, final_url = await _fetch_url(url)

    if html is None:
        return ContentResult(
            score=0.0,
            available=False,
            signals=[],
            duration_ms=int((perf_counter() - t_start) * 1000),
        )

    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")

    base_parsed = urlparse(final_url)
    base_host = base_parsed.netloc or ""
    title_tag = soup.find("title")
    title = title_tag.get_text(strip=True) if title_tag else None

    # ── Forms ────────────────────────────────────────────────────────
    has_login_form, has_password_field, has_payment_field, submits_externally, ext_actions = \
        _analyse_forms(soup, final_url)

    if has_login_form:
        signals.append(StageSignal(
            name="login_form", value=True, weight=2.0,
            is_suspicious=True, description="Login form detected"
        ))
    if has_password_field:
        signals.append(StageSignal(
            name="password_field", value=True, weight=2.5,
            is_suspicious=True, description="Password input field detected"
        ))
    if has_payment_field:
        signals.append(StageSignal(
            name="payment_field", value=True, weight=3.0,
            is_suspicious=True, description="Payment/financial field detected (credit card, SSN, etc.)"
        ))
    if submits_externally:
        signals.append(StageSignal(
            name="external_form_submit", value=ext_actions[:2], weight=4.0,
            is_suspicious=True,
            description=f"Form submits credentials to external domain: {ext_actions[0] if ext_actions else '?'}"
        ))

    # ── Scripts ──────────────────────────────────────────────────────
    ext_scripts, obf_scripts = _analyse_scripts(soup, base_host)
    if ext_scripts > 5:
        signals.append(StageSignal(
            name="many_external_scripts", value=ext_scripts, weight=1.0,
            is_suspicious=True, description=f"{ext_scripts} external scripts loaded"
        ))
    if obf_scripts > 0:
        signals.append(StageSignal(
            name="obfuscated_scripts", value=obf_scripts, weight=2.0,
            is_suspicious=True, description=f"{obf_scripts} obfuscated script(s) detected"
        ))

    # ── iFrames ──────────────────────────────────────────────────────
    iframes = soup.find_all("iframe")
    iframe_count = len(iframes)
    suspicious_iframes = [
        f for f in iframes
        if not f.get("sandbox") and f.get("src", "")
    ]
    if suspicious_iframes:
        signals.append(StageSignal(
            name="unsandboxed_iframe", value=len(suspicious_iframes), weight=2.0,
            is_suspicious=True,
            description=f"{len(suspicious_iframes)} iframe(s) without sandbox attribute"
        ))

    # ── Brand indicators ──────────────────────────────────────────────
    brand_keywords = _find_brand_indicators(soup, url)
    if brand_keywords:
        signals.append(StageSignal(
            name="brand_keywords", value=brand_keywords, weight=1.5,
            is_suspicious=True,
            description=f"Brand(s) referenced in page: {', '.join(brand_keywords)}"
        ))

    # ── Trust signals (inverse) ───────────────────────────────────────
    page_text = soup.get_text().lower()
    has_privacy = "privacy policy" in page_text or "privacy notice" in page_text
    has_terms = "terms of service" in page_text or "terms and conditions" in page_text
    if not has_privacy and not has_terms and has_login_form:
        signals.append(StageSignal(
            name="missing_legal_links", value=True, weight=1.0,
            is_suspicious=True,
            description="Login form with no privacy policy or ToS links"
        ))

    # ── Cloaking ─────────────────────────────────────────────────────
    cloaking_detected = await _detect_cloaking(url, html)
    if cloaking_detected:
        signals.append(StageSignal(
            name="cloaking", value=True, weight=3.5,
            is_suspicious=True,
            description="Cloaking detected — page shows different content to bots vs humans"
        ))

    # ── Redirect chain in content ─────────────────────────────────────
    if len(redirect_history) > 3:
        signals.append(StageSignal(
            name="redirect_chain", value=len(redirect_history), weight=1.0,
            is_suspicious=True, description=f"Long redirect chain: {len(redirect_history)} hops"
        ))

    # ── Scoring ───────────────────────────────────────────────────────
    score = 0.0
    if signals:
        critical_signals = [s for s in signals if s.weight >= 3.0]
        major_signals = [s for s in signals if 1.5 <= s.weight < 3.0]
        minor_signals = [s for s in signals if s.weight < 1.5]

        score += len(critical_signals) * 25
        score += len(major_signals) * 12
        score += len(minor_signals) * 5
        score = min(score, 100.0)

    # Hard overrides
    if submits_externally and has_password_field:
        score = max(score, 80.0)
    if cloaking_detected:
        score = max(score, 70.0)

    duration_ms = int((perf_counter() - t_start) * 1000)
    logger.info(
        "stage2_complete",
        url=url, score=score, login_form=has_login_form,
        external_submit=submits_externally, duration_ms=duration_ms
    )

    return ContentResult(
        score=round(score, 2),
        available=True,
        signals=signals,
        has_login_form=has_login_form,
        has_password_field=has_password_field,
        has_payment_field=has_payment_field,
        form_submits_externally=submits_externally,
        iframe_count=iframe_count,
        external_script_count=ext_scripts,
        obfuscated_scripts=obf_scripts,
        brand_keywords=brand_keywords,
        title=title,
        cloaking_detected=cloaking_detected,
        duration_ms=duration_ms,
    )
