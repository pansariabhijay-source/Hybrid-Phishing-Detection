"""
Stage 3 — Visual Intelligence

Uses Playwright to render the page in a real browser and analyzes
the screenshot for brand impersonation, phishing templates, fake
security indicators, and other visual attacks.

Degrades gracefully if Playwright is not installed.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import os
from pathlib import Path
from time import perf_counter
from typing import Any

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import StageSignal, VisualResult

logger = get_logger(__name__)
settings = get_settings()

SCREENSHOT_DIR = Path("./screenshots")
SCREENSHOT_DIR.mkdir(exist_ok=True)

# ── Known phishing template fingerprints ──────────────────────────────────────
# Each entry: (template_name, key_text_signatures, key_color_patterns)
# In production, these would be CLIP embeddings. Here we use OCR text matching.

PHISHING_TEMPLATES: dict[str, dict[str, Any]] = {
    "microsoft_365_login": {
        "ocr_keywords": ["sign in", "microsoft", "email", "phone", "skype", "next"],
        "brand": "Microsoft",
        "min_keyword_matches": 3,
    },
    "google_workspace_login": {
        "ocr_keywords": ["sign in", "google", "gmail", "email or phone", "forgot email"],
        "brand": "Google",
        "min_keyword_matches": 3,
    },
    "apple_id_login": {
        "ocr_keywords": ["apple id", "sign in", "apple", "icloud", "password"],
        "brand": "Apple",
        "min_keyword_matches": 3,
    },
    "paypal_login": {
        "ocr_keywords": ["paypal", "email", "password", "log in", "pay"],
        "brand": "PayPal",
        "min_keyword_matches": 3,
    },
    "chase_banking": {
        "ocr_keywords": ["chase", "sign in", "user id", "password", "banking"],
        "brand": "Chase",
        "min_keyword_matches": 3,
    },
    "coinbase_crypto": {
        "ocr_keywords": ["coinbase", "email", "password", "sign in", "cryptocurrency", "bitcoin"],
        "brand": "Coinbase",
        "min_keyword_matches": 3,
    },
    "docusign_phish": {
        "ocr_keywords": ["docusign", "review document", "sign", "document"],
        "brand": "DocuSign",
        "min_keyword_matches": 2,
    },
    "dhl_notification": {
        "ocr_keywords": ["dhl", "parcel", "delivery", "tracking", "shipment"],
        "brand": "DHL",
        "min_keyword_matches": 3,
    },
}

FAKE_SECURITY_PATTERNS = [
    "secure connection", "100% secure", "ssl secured", "padlock",
    "verified by visa", "mcafee secure", "norton secured",
    "site is safe", "protected by",
]

URGENCY_PATTERNS = [
    "immediate action", "act now", "expire", "suspended", "limited time",
    "urgent", "verify now", "account locked", "click here immediately",
    "within 24 hours", "your account will be",
]


# ── Playwright wrapper ────────────────────────────────────────────────────────

async def _capture_screenshot(url: str) -> tuple[bytes | None, str | None]:
    """Capture full-page screenshot using Playwright."""
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        logger.debug("playwright_not_installed")
        return None, None

    screenshot_bytes = None
    final_url = url

    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                ],
            )
            context = await browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent=settings.USER_AGENT,
                ignore_https_errors=True,
            )
            page = await context.new_page()

            # Block resource-heavy content
            await page.route("**/*.{mp4,webm,ogg,mp3,wav,flac,aac}", lambda r: r.abort())

            try:
                resp = await asyncio.wait_for(
                    page.goto(url, wait_until="networkidle"),
                    timeout=settings.PLAYWRIGHT_TIMEOUT,
                )
                final_url = page.url
            except asyncio.TimeoutError:
                # Try with domcontentloaded if networkidle times out
                await page.goto(url, wait_until="domcontentloaded")
                final_url = page.url

            # Small wait for dynamic content
            await asyncio.sleep(1.0)

            screenshot_bytes = await page.screenshot(
                type="png",
                full_page=False,  # viewport screenshot for phishing detection
                clip={"x": 0, "y": 0, "width": 1280, "height": 800},
            )
            await browser.close()

    except Exception as exc:
        logger.warning("playwright_capture_failed", url=url, error=str(exc))
        return None, None

    return screenshot_bytes, final_url


def _run_ocr(image_bytes: bytes) -> str:
    """Run OCR on screenshot using EasyOCR or fallback."""
    try:
        import easyocr
        import numpy as np
        from PIL import Image

        img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        img_array = np.array(img)
        reader = easyocr.Reader(["en"], gpu=False, verbose=False)
        results = reader.readtext(img_array, detail=0, paragraph=True)
        return " ".join(results).lower()
    except ImportError:
        pass

    # Fallback: pytesseract
    try:
        import pytesseract
        from PIL import Image
        img = Image.open(io.BytesIO(image_bytes))
        return pytesseract.image_to_string(img).lower()
    except Exception:
        pass

    return ""


def _match_phishing_templates(ocr_text: str) -> tuple[str | None, float, str | None]:
    """Match OCR text against known phishing templates."""
    best_match = None
    best_score = 0.0
    best_brand = None

    ocr_lower = ocr_text.lower()
    for template_name, cfg in PHISHING_TEMPLATES.items():
        keywords = cfg["ocr_keywords"]
        matches = sum(1 for kw in keywords if kw in ocr_lower)
        score = matches / len(keywords)
        if matches >= cfg["min_keyword_matches"] and score > best_score:
            best_score = score
            best_match = template_name
            best_brand = cfg["brand"]

    return best_match, best_score, best_brand


def _detect_brand_in_screenshot(ocr_text: str) -> tuple[str | None, float]:
    """Detect brand name in screenshot text."""
    ocr_lower = ocr_text.lower()
    brand_weights = {
        "microsoft": 3, "google": 3, "apple": 3, "paypal": 3,
        "amazon": 2, "facebook": 2, "instagram": 2,
        "chase": 2, "bank of america": 2, "wells fargo": 2,
        "coinbase": 2, "binance": 2, "metamask": 2,
        "docusign": 2, "dropbox": 2,
        "netflix": 1, "spotify": 1, "linkedin": 1,
    }
    found = {brand: w for brand, w in brand_weights.items() if brand in ocr_lower}
    if not found:
        return None, 0.0
    best = max(found, key=found.get)
    confidence = min(found[best] / 3.0, 1.0)
    return best, confidence


def _detect_fake_security_indicators(ocr_text: str) -> bool:
    """Detect fake security seals and badges in OCR text."""
    ocr_lower = ocr_text.lower()
    return any(pat in ocr_lower for pat in FAKE_SECURITY_PATTERNS)


def _detect_urgency_language(ocr_text: str) -> bool:
    ocr_lower = ocr_text.lower()
    return any(pat in ocr_lower for pat in URGENCY_PATTERNS)


def _save_screenshot(image_bytes: bytes, url: str) -> str:
    """Save screenshot and return its path."""
    url_hash = hashlib.sha256(url.encode()).hexdigest()[:16]
    path = SCREENSHOT_DIR / f"{url_hash}.png"
    path.write_bytes(image_bytes)
    return str(path)


# ── Main stage function ───────────────────────────────────────────────────────

async def run(url: str) -> VisualResult:
    t_start = perf_counter()

    screenshot_bytes, final_url = await _capture_screenshot(url)

    if screenshot_bytes is None:
        return VisualResult(
            score=0.0,
            available=False,
            duration_ms=int((perf_counter() - t_start) * 1000),
        )

    # Save screenshot
    screenshot_path = _save_screenshot(screenshot_bytes, url)

    # OCR
    ocr_text = await asyncio.get_event_loop().run_in_executor(
        None, _run_ocr, screenshot_bytes
    )

    # Template matching
    template_match, template_confidence, detected_brand_from_template = \
        _match_phishing_templates(ocr_text)

    # Brand detection
    brand_detected, brand_confidence = _detect_brand_in_screenshot(ocr_text)
    if detected_brand_from_template and not brand_detected:
        brand_detected = detected_brand_from_template
        brand_confidence = template_confidence

    # Fake security indicators
    fake_security = _detect_fake_security_indicators(ocr_text)
    urgency = _detect_urgency_language(ocr_text)

    # ── Scoring ───────────────────────────────────────────────────────
    score = 0.0

    if template_match:
        # High-confidence phishing template match
        score = template_confidence * 85
    elif brand_detected and brand_confidence > 0.5:
        # Brand present in screenshot but no template match
        score = brand_confidence * 40

    if fake_security:
        score = max(score, 30)
        score += 15

    if urgency:
        score += 10

    score = min(score, 100.0)

    duration_ms = int((perf_counter() - t_start) * 1000)
    logger.info(
        "stage3_complete",
        url=url, score=score, template=template_match,
        brand=brand_detected, duration_ms=duration_ms
    )

    return VisualResult(
        score=round(score, 2),
        available=True,
        screenshot_path=screenshot_path,
        ocr_text=ocr_text[:2000] if ocr_text else None,
        brand_detected=brand_detected,
        brand_confidence=round(brand_confidence, 2),
        template_match=template_match,
        template_confidence=round(template_confidence, 2),
        fake_security_indicators=fake_security,
        duration_ms=duration_ms,
    )
