"""
Stage 1 — URL Intelligence

Everything we can learn from: URL structure, DNS, WHOIS, SSL cert,
threat intelligence APIs, typosquatting analysis, homoglyph detection.
No page fetch. Runs concurrently.
"""
from __future__ import annotations

import asyncio
import ipaddress
import math
import re
import unicodedata
from collections import Counter
from time import perf_counter
from typing import Any
from urllib.parse import urlparse

import aiodns
import tldextract

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import (
    AbuseIPDBResult,
    DomainInfo,
    GoogleSafeBrowsingResult,
    OpenPhishResult,
    StageSignal,
    ThreatIntelResult,
    URLHausResult,
    URLIntelResult,
    VirusTotalResult,
)
from ..services import (
    abuseipdb_service,
    dns_service,
    gsb_service,
    openphish_service,
    ssl_service,
    urlhaus_service,
    virustotal_service,
    whois_service,
)

logger = get_logger(__name__)
settings = get_settings()

# ── Brand database ────────────────────────────────────────────────────────────

TOP_BRANDS = [
    "google", "facebook", "amazon", "apple", "microsoft", "paypal",
    "netflix", "instagram", "twitter", "linkedin", "yahoo", "youtube",
    "github", "ebay", "dropbox", "chase", "wellsfargo", "bankofamerica",
    "citibank", "americanexpress", "irs", "usps", "fedex", "ups",
    "spotify", "tiktok", "snapchat", "pinterest", "reddit", "whatsapp",
    "telegram", "discord", "steam", "adobe", "salesforce", "oracle",
    "coinbase", "binance", "metamask", "kraken", "blockchain",
    "docusign", "zoom", "slack", "notion", "atlassian", "cloudflare",
    "mailchimp", "squarespace", "shopify", "stripe", "twilio",
    "dhl", "tnt", "dpd", "royalmail", "usbank", "tdbank",
    "schwab", "vanguard", "fidelity", "robinhood", "etrade",
    "onedrive", "sharepoint", "outlook", "office365", "azure",
    "aws", "googlecloud", "firebase", "heroku", "vercel",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "rebrand.ly", "cutt.ly", "short.io", "tiny.cc", "is.gd", "v.gd",
    "bl.ink", "snip.ly", "clickmeter.com", "hyperurl.co", "br.do",
    "yourls.org", "urlshortener.com", "shorte.st", "adf.ly",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "pw", "top", "xyz", "cn", "ru",
    "info", "biz", "work", "click", "loan", "win", "racing", "party",
    "faith", "download", "review", "trade", "date", "accountant",
    "stream", "men", "bid", "website", "site", "online", "live",
    "support", "help", "service", "secure", "bank", "pay",
}

# Unicode homoglyph map (confusable characters → ASCII)
_HOMOGLYPH_MAP: dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "х": "x", "і": "i", "ј": "j",
    "һ": "h", "ᴏ": "o", "ᴀ": "a",
    "ο": "o", "α": "a", "ε": "e",
    "ı": "i", "ɩ": "i", "ɪ": "i",
    "ρ": "p", "κ": "k",
    "ẚ": "a", "օ": "p",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "b", "7": "t",
}


# ── Utility functions ─────────────────────────────────────────────────────────

def _damerau_levenshtein(s: str, t: str) -> int:
    """Damerau-Levenshtein distance (handles transpositions — typosquatting)."""
    m, n = len(s), len(t)
    if m == 0: return n
    if n == 0: return m
    d = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1): d[i][0] = i
    for j in range(n + 1): d[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if s[i-1] == t[j-1] else 1
            d[i][j] = min(
                d[i-1][j] + 1,
                d[i][j-1] + 1,
                d[i-1][j-1] + cost,
            )
            if i > 1 and j > 1 and s[i-1] == t[j-2] and s[i-2] == t[j-1]:
                d[i][j] = min(d[i][j], d[i-2][j-2] + cost)
    return d[m][n]


def _normalise_homoglyphs(text: str) -> str:
    """Replace known homoglyphs with their ASCII equivalents."""
    result = []
    for ch in text.lower():
        result.append(_HOMOGLYPH_MAP.get(ch, ch))
    return "".join(result)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _detect_typosquat(domain: str) -> tuple[str | None, int]:
    """Returns (closest_brand, edit_distance) or (None, inf).

    Checks both the full domain and each hyphen-split part so that
    'paypa1-login-secure' is matched against 'paypal'.
    Compares the homoglyph-normalised form so that digit/glyph substitutions
    (paypa1 → paypal, distance 0 after norm) are caught as typosquats.
    """
    candidates = [domain] + domain.split("-")
    best_brand, best_dist = None, 999

    for part in candidates:
        if len(part) < 3:
            continue
        norm = _normalise_homoglyphs(part)
        for brand in TOP_BRANDS:
            if abs(len(norm) - len(brand)) > 3:
                continue  # skip obviously mismatched lengths
            d = _damerau_levenshtein(norm, brand)
            if d < best_dist:
                best_dist = d
                best_brand = brand
                _matched_part = part

    if best_brand is None:
        return None, 999

    # Normalised form matches a brand exactly
    if best_dist == 0:
        # Check if the original part was already the real brand (no substitutions)
        for part in candidates:
            if _normalise_homoglyphs(part) == best_brand and part.lower() == best_brand:
                return None, 0  # legitimate
        return best_brand, 1  # homoglyph/digit substitution typosquat

    return (best_brand, best_dist) if best_dist <= 3 else (None, best_dist)


def _detect_homoglyph(domain: str) -> tuple[bool, str | None]:
    """Returns (is_homoglyph, ascii_equivalent)."""
    try:
        domain.encode("ascii")
        return False, None
    except UnicodeEncodeError:
        pass
    normalised = _normalise_homoglyphs(domain)
    if normalised != domain.lower() and normalised in TOP_BRANDS:
        return True, normalised
    # Check via NFKC normalisation
    nfkc = unicodedata.normalize("NFKC", domain)
    if nfkc != domain and nfkc.lower() in [b + ".com" for b in TOP_BRANDS]:
        return True, nfkc
    return False, None


def _brand_in_wrong_position(subdomain: str, domain: str) -> str | None:
    """Detect 'paypal.evil.com' — brand in subdomain, not in domain."""
    if not subdomain:
        return None
    for brand in TOP_BRANDS:
        if brand in subdomain.lower() and brand not in domain.lower():
            return brand
    return None


def _score_url_structure(url: str, parsed: Any, ext: Any) -> tuple[float, list[StageSignal]]:
    """Score the URL structure itself. Returns (0-100, signals)."""
    signals: list[StageSignal] = []
    risk = 0.0

    domain = ext.domain or ""
    subdomain = ext.subdomain or ""
    suffix = ext.suffix or ""
    path = parsed.path or ""
    query = parsed.query or ""

    url_len = len(url)
    if url_len > 100:
        s = min((url_len - 100) / 10, 20.0)
        risk += s
        signals.append(StageSignal(
            name="long_url", value=url_len, weight=0.8,
            is_suspicious=True, description=f"URL length {url_len} chars (>100 is suspicious)"
        ))

    # IP address as host
    try:
        ipaddress.ip_address(parsed.hostname or "")
        risk += 30
        signals.append(StageSignal(
            name="ip_in_url", value=parsed.hostname, weight=2.0,
            is_suspicious=True, description="IP address used as host — bypasses domain reputation"
        ))
    except ValueError:
        pass

    # Suspicious TLD
    tld_leaf = (suffix or "").split(".")[-1].lower()
    if tld_leaf in SUSPICIOUS_TLDS:
        risk += 15
        signals.append(StageSignal(
            name="suspicious_tld", value=tld_leaf, weight=1.5,
            is_suspicious=True, description=f".{tld_leaf} TLD has high phishing abuse rate"
        ))

    # HTTP (not HTTPS)
    if not url.startswith("https://"):
        risk += 10
        signals.append(StageSignal(
            name="not_https", value="http", weight=1.0,
            is_suspicious=True, description="No TLS encryption"
        ))

    # @ sign in URL
    if "@" in url:
        risk += 25
        signals.append(StageSignal(
            name="at_sign_in_url", value=True, weight=2.0,
            is_suspicious=True, description="@ in URL hides real domain"
        ))

    # Excessive subdomains
    sub_depth = len([s for s in subdomain.split(".") if s]) if subdomain else 0
    if sub_depth >= 3:
        risk += 10
        signals.append(StageSignal(
            name="deep_subdomain", value=sub_depth, weight=1.0,
            is_suspicious=True, description=f"Unusual subdomain depth: {sub_depth}"
        ))

    # Brand in subdomain (not domain)
    brand_sub = _brand_in_wrong_position(subdomain, domain)
    if brand_sub:
        risk += 35
        signals.append(StageSignal(
            name="brand_in_subdomain", value=brand_sub, weight=3.0,
            is_suspicious=True,
            description=f"'{brand_sub}' in subdomain (not domain) — classic impersonation technique"
        ))

    # Brand embedded in hyphenated domain (secure-apple-id-verify.net)
    if domain and "-" in domain and not brand_sub:
        parts = domain.lower().split("-")
        for brand in TOP_BRANDS:
            if brand in parts and domain.lower() != brand:
                risk += 30
                signals.append(StageSignal(
                    name="brand_in_domain_name", value=brand, weight=2.5,
                    is_suspicious=True,
                    description=f"Brand '{brand}' embedded in hyphenated domain — impersonation pattern"
                ))
                break

    # Digit ratio in domain
    if domain:
        digit_ratio = sum(c.isdigit() for c in domain) / len(domain)
        if digit_ratio > 0.4:
            risk += 10
            signals.append(StageSignal(
                name="high_digit_ratio", value=round(digit_ratio, 2), weight=0.8,
                is_suspicious=True, description="High digit ratio in domain"
            ))

    # Domain entropy (DGA detection)
    if domain:
        entropy = _shannon_entropy(domain)
        if entropy > 3.5:
            risk += 15
            signals.append(StageSignal(
                name="high_domain_entropy", value=round(entropy, 2), weight=1.2,
                is_suspicious=True, description=f"Domain entropy {entropy:.2f} suggests DGA or random generation"
            ))

    # Percent encoding in host
    if parsed.hostname and "%" in parsed.hostname:
        risk += 20
        signals.append(StageSignal(
            name="encoded_hostname", value=True, weight=1.8,
            is_suspicious=True, description="Percent-encoded characters in hostname"
        ))

    # Path depth
    path_depth = len([p for p in path.split("/") if p])
    if path_depth > 6:
        risk += 5
        signals.append(StageSignal(
            name="deep_path", value=path_depth, weight=0.5,
            is_suspicious=True, description=f"Unusually deep path: {path_depth} segments"
        ))

    # Phishing keywords in path
    phishing_keywords = ["login", "signin", "verify", "secure", "account", "update",
                         "confirm", "validate", "banking", "auth", "password", "credential"]
    found_kw = [k for k in phishing_keywords if k in path.lower() or k in query.lower()]
    if found_kw:
        risk += min(len(found_kw) * 8, 25)
        signals.append(StageSignal(
            name="phishing_keywords", value=found_kw, weight=1.5,
            is_suspicious=True, description=f"Phishing keywords in URL: {', '.join(found_kw)}"
        ))

    return min(risk, 100.0), signals


# ── Main stage function ───────────────────────────────────────────────────────

async def run(url: str, request_ip: str | None = None) -> URLIntelResult:
    t_start = perf_counter()

    try:
        parsed = urlparse(url)
        ext = tldextract.extract(url)
        domain = ext.domain or ""
        subdomain = ext.subdomain or ""
        suffix = ext.suffix or ""
        full_domain = f"{domain}.{suffix}" if suffix else domain

        is_url_shortener = full_domain.lower() in URL_SHORTENERS

        # ── Parallel external lookups ──────────────────────────────────
        tasks = {
            "dns": asyncio.create_task(_safe(dns_service.lookup(full_domain))),
            "whois": asyncio.create_task(_safe(whois_service.lookup(full_domain))),
            "ssl": asyncio.create_task(_safe(ssl_service.check(parsed.hostname or full_domain))),
            "vt": asyncio.create_task(_safe(virustotal_service.check(url))),
            "gsb": asyncio.create_task(_safe(gsb_service.check(url))),
            "openphish": asyncio.create_task(_safe(openphish_service.check(url))),
            "urlhaus": asyncio.create_task(_safe(urlhaus_service.check(url))),
            "abuseipdb": asyncio.create_task(_safe(abuseipdb_service.check(parsed.hostname or full_domain))),
        }

        # Run redirect chain separately (async HTTP follow)
        redirect_task = asyncio.create_task(_safe(_follow_redirects(url)))

        # URL structure scoring (synchronous, instant)
        url_struct_score, struct_signals = _score_url_structure(url, parsed, ext)

        # Typosquatting
        typosquat_brand, typosquat_dist = _detect_typosquat(domain)
        homoglyph, homoglyph_norm = _detect_homoglyph(parsed.hostname or full_domain)

        # Await all tasks
        results = {}
        for name, task in tasks.items():
            results[name] = await task

        redirect_chain, final_url = await redirect_task or ([], url)

        dns_info = results.get("dns") or {}
        whois_info = results.get("whois") or {}
        ssl_info = results.get("ssl") or {}
        vt_raw = results.get("vt")
        gsb_raw = results.get("gsb")
        openphish_raw = results.get("openphish")
        urlhaus_raw = results.get("urlhaus")
        abuseipdb_raw = results.get("abuseipdb")

        # ── Build threat intel object ─────────────────────────────────
        threat_intel = ThreatIntelResult(
            virustotal=vt_raw,
            google_safe_browsing=gsb_raw,
            openphish=openphish_raw,
            urlhaus=urlhaus_raw,
            abuseipdb=abuseipdb_raw,
        )

        # ── Build domain info ─────────────────────────────────────────
        age_days = whois_info.get("age_days")
        domain_info = DomainInfo(
            domain=domain,
            tld=suffix,
            subdomain=subdomain or None,
            is_ip=bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", domain)),
            age_days=age_days,
            is_newly_registered=age_days is not None and age_days < 30,
            registrar=whois_info.get("registrar"),
            country=whois_info.get("country"),
            ssl_issuer=ssl_info.get("issuer"),
            ssl_days_valid=ssl_info.get("days_valid"),
            ssl_is_wildcard=ssl_info.get("is_wildcard", False),
            dns_a_records=dns_info.get("a_records", []),
            has_mx=bool(dns_info.get("mx_records")),
            has_spf=bool(dns_info.get("spf")),
            has_dmarc=bool(dns_info.get("dmarc")),
            asn=dns_info.get("asn"),
        )

        # ── Aggregate signals ─────────────────────────────────────────
        all_signals = list(struct_signals)
        threat_score = 0.0

        # Threat intel signals
        if threat_intel.has_definitive_malicious:
            threat_score = 100.0
            all_signals.append(StageSignal(
                name="threat_intel_hit", value=True, weight=10.0,
                is_suspicious=True, description="URL confirmed malicious by threat intelligence"
            ))
        else:
            if vt_raw and vt_raw.malicious > 0:
                s = min(vt_raw.malicious * 12, 60)
                threat_score += s
                all_signals.append(StageSignal(
                    name="virustotal_detections", value=vt_raw.malicious,
                    weight=2.0, is_suspicious=True,
                    description=f"VirusTotal: {vt_raw.malicious} malicious detections"
                ))
            if abuseipdb_raw and abuseipdb_raw.abuse_score > 50:
                s = abuseipdb_raw.abuse_score * 0.4
                threat_score += s
                all_signals.append(StageSignal(
                    name="abuseipdb_score", value=abuseipdb_raw.abuse_score,
                    weight=1.5, is_suspicious=True,
                    description=f"AbuseIPDB confidence: {abuseipdb_raw.abuse_score}%"
                ))

        # Typosquatting signal
        typosquat_score = 0.0
        if typosquat_brand and typosquat_dist <= 2:
            typosquat_score = 40 - (typosquat_dist - 1) * 10
            all_signals.append(StageSignal(
                name="typosquatting", value={"brand": typosquat_brand, "distance": typosquat_dist},
                weight=3.0, is_suspicious=True,
                description=f"Domain is {typosquat_dist} edit(s) from '{typosquat_brand}' (typosquatting)"
            ))

        # Homoglyph signal
        homoglyph_score = 0.0
        if homoglyph:
            homoglyph_score = 50
            all_signals.append(StageSignal(
                name="homoglyph_attack", value=parsed.hostname, weight=4.0,
                is_suspicious=True,
                description=f"Unicode homoglyph attack detected — looks like '{homoglyph_norm}'"
            ))

        # Domain age signal
        domain_age_score = 0.0
        if age_days is not None and age_days < 7:
            domain_age_score = max(0, 40 - age_days * 4)
            all_signals.append(StageSignal(
                name="new_domain", value=age_days,
                weight=2.0, is_suspicious=True,
                description=f"Domain only {age_days} day(s) old — high-risk age bracket"
            ))

        # SSL signals
        ssl_score = 0.0
        if ssl_info.get("valid") is False:
            ssl_score = 15
            all_signals.append(StageSignal(
                name="invalid_ssl", value=False, weight=1.5,
                is_suspicious=True, description="Invalid or missing SSL certificate"
            ))

        # Redirect chain (URL shortener → could hide destination)
        redirect_score = 0.0
        if is_url_shortener and final_url and final_url != url:
            redirect_score = 5  # neutral; we'll scan the final URL
            all_signals.append(StageSignal(
                name="url_shortener", value=full_domain, weight=0.5,
                is_suspicious=False, description=f"URL shortener — scanning final destination: {final_url}"
            ))
        if len(redirect_chain) > 3:
            redirect_score += (len(redirect_chain) - 3) * 5
            all_signals.append(StageSignal(
                name="redirect_chain", value=len(redirect_chain), weight=0.8,
                is_suspicious=True,
                description=f"Long redirect chain ({len(redirect_chain)} hops) may hide destination"
            ))

        # Weighted combination
        scores = [
            (url_struct_score, 0.25),
            (threat_score, 0.35),
            (typosquat_score, 0.15),
            (homoglyph_score, 0.10),
            (domain_age_score, 0.10),
            (ssl_score, 0.03),
            (redirect_score, 0.02),
        ]
        final_score = sum(s * w for s, w in scores) / sum(w for _, w in scores) * sum(w for _, w in scores)
        final_score = min(max(final_score, 0), 100)

        # Hard overrides: confirmed malicious or strong structural signals
        if threat_intel.has_definitive_malicious:
            final_score = max(final_score, 90.0)
        if homoglyph:
            final_score = max(final_score, 75.0)
        if typosquat_brand and typosquat_dist <= 1:
            final_score = max(final_score, 65.0)
        # Brand embedded in hyphenated domain (secure-apple-id-verify.net)
        _has_brand_in_domain = any(s.name == "brand_in_domain_name" for s in all_signals)
        if _has_brand_in_domain:
            final_score = max(final_score, 60.0)
        # Brand impersonation in subdomain is always high-risk
        if any(s.name == "brand_in_subdomain" for s in all_signals):
            final_score = max(final_score, 70.0)

        duration_ms = int((perf_counter() - t_start) * 1000)
        logger.info(
            "stage1_complete",
            url=url, score=final_score, typosquat=typosquat_brand,
            homoglyph=homoglyph, duration_ms=duration_ms
        )

        return URLIntelResult(
            score=round(final_score, 2),
            signals=all_signals,
            domain_info=domain_info,
            threat_intel=threat_intel,
            typosquat_target=typosquat_brand,
            homoglyph_detected=homoglyph,
            is_url_shortener=is_url_shortener,
            redirect_chain=redirect_chain,
            final_url=final_url,
            duration_ms=duration_ms,
        )

    except Exception as exc:
        logger.error("stage1_error", url=url, error=str(exc))
        return URLIntelResult(
            score=50.0,
            signals=[],
            duration_ms=int((perf_counter() - t_start) * 1000),
        )


async def _follow_redirects(url: str, max_hops: int = 10) -> tuple[list[str], str]:
    """Follow redirect chain and return (chain, final_url)."""
    import httpx
    chain = [url]
    try:
        async with httpx.AsyncClient(
            follow_redirects=False,
            timeout=settings.FETCH_TIMEOUT,
            headers={"User-Agent": settings.USER_AGENT},
        ) as client:
            current = url
            for _ in range(max_hops):
                resp = await client.get(current)
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location", "")
                    if not location or location == current:
                        break
                    if not location.startswith("http"):
                        from urllib.parse import urljoin
                        location = urljoin(current, location)
                    chain.append(location)
                    current = location
                else:
                    break
    except Exception:
        pass
    return chain, chain[-1]


async def _safe(coro: Any) -> Any:
    """Run a coroutine, returning None on error."""
    try:
        return await asyncio.wait_for(coro, timeout=settings.VT_TIMEOUT)
    except Exception:
        return None
