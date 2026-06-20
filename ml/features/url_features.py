"""
URL-level feature extraction (35 features).
Pure computation — no network calls, no page fetch.
Used at both training time and inference time — must be identical.
"""
from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from urllib.parse import urlparse

import tldextract

# ── Constants ──────────────────────────────────────────────────────────────────

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "rebrand.ly", "cutt.ly", "short.io", "tiny.cc", "is.gd", "v.gd",
    "bl.ink", "snip.ly", "adf.ly", "shorte.st",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "pw", "top", "xyz", "cn",
    "info", "biz", "work", "click", "loan", "win", "racing", "party",
    "faith", "download", "review", "trade", "date", "accountant",
    "stream", "men", "bid", "website", "site", "online", "live",
    "support", "help", "service", "secure", "bank", "pay",
}

PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "logon", "log-in",
    "verify", "validate", "secure", "confirm", "update",
    "account", "password", "credential", "auth", "authentication",
    "bank", "banking", "transfer", "wire", "billing", "invoice",
    "paypal", "amazon", "apple", "microsoft", "google",
    "support", "help", "recover", "reset",
}

POPULAR_BRANDS_500 = [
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
    "aws", "firebase", "heroku", "vercel", "netlify",
    "chase", "nab", "commonwealth", "westpac", "anz",
    "halifax", "lloyds", "barclays", "hsbc", "natwest", "santander",
]

# Unicode confusable map
_CONFUSABLES: dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "і": "i", "ј": "j", "һ": "h", "ο": "o", "α": "a", "ε": "e",
    "ρ": "p", "κ": "k", "ı": "i", "ɪ": "i",
}

FEATURE_NAMES = [
    # Basic metrics
    "url_length", "domain_length", "path_length", "query_length",
    "tld_length", "subdomain_count",
    # Character analysis
    "digit_ratio", "letter_ratio", "special_char_ratio", "uppercase_ratio",
    # Count features
    "num_dots", "num_hyphens", "num_underscores", "num_slashes",
    "num_equals", "num_ampersands", "num_at_signs", "num_percent_encoded",
    "num_question_marks",
    # Structural
    "path_depth", "has_port", "is_https",
    "has_double_slash_in_path", "has_at_in_url",
    # Entropy
    "url_entropy", "domain_entropy",
    # Detection features
    "is_ip_host", "is_url_shortener", "suspicious_tld",
    "phishing_keyword_count", "brand_in_subdomain",
    "typosquat_min_distance",
    "homoglyph_count",
    "digit_in_domain_ratio",
]

assert len(FEATURE_NAMES) == 35, f"Expected 35 features, got {len(FEATURE_NAMES)}"


# ── Utilities ──────────────────────────────────────────────────────────────────

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _damerau_levenshtein(s: str, t: str) -> int:
    m, n = len(s), len(t)
    if m == 0: return n
    if n == 0: return m
    d = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1): d[i][0] = i
    for j in range(n + 1): d[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if s[i-1] == t[j-1] else 1
            d[i][j] = min(d[i-1][j] + 1, d[i][j-1] + 1, d[i-1][j-1] + cost)
            if i > 1 and j > 1 and s[i-1] == t[j-2] and s[i-2] == t[j-1]:
                d[i][j] = min(d[i][j], d[i-2][j-2] + cost)
    return d[m][n]


def _min_brand_distance(domain: str) -> int:
    """Minimum Damerau-Levenshtein distance from any brand. 0 = exact match."""
    domain_lower = domain.lower()
    min_dist = 999
    for brand in POPULAR_BRANDS_500:
        if len(domain_lower) < 3 or len(brand) < 3:
            continue
        if abs(len(domain_lower) - len(brand)) > 4:
            continue
        d = _damerau_levenshtein(domain_lower, brand)
        if d < min_dist:
            min_dist = d
        if min_dist == 0:
            break
    return min_dist


def _count_homoglyphs(text: str) -> int:
    try:
        text.encode("ascii")
        return 0
    except UnicodeEncodeError:
        pass
    count = 0
    for ch in text:
        if ch in _CONFUSABLES:
            count += 1
        elif ord(ch) > 127 and unicodedata.category(ch) in ("Ll", "Lu", "Nd"):
            count += 1
    return count


def _brand_in_subdomain(subdomain: str, domain: str) -> bool:
    """Returns True if any brand appears in subdomain but not in domain."""
    if not subdomain:
        return False
    sub_lower = subdomain.lower()
    dom_lower = domain.lower()
    for brand in POPULAR_BRANDS_500[:50]:  # top 50 brands only (performance)
        if brand in sub_lower and brand not in dom_lower:
            return True
    return False


# ── Main extraction function ───────────────────────────────────────────────────

def extract_url_features(url: str) -> tuple[list[float], list[str]]:
    """
    Extract 35 URL-level features.
    Returns (feature_values, feature_names).
    Feature values are ordered to match FEATURE_NAMES.
    """
    features: dict[str, float] = {}

    try:
        url = url.strip()
        if not url.startswith(("http://", "https://", "ftp://")):
            url = "https://" + url

        parsed = urlparse(url)
        ext = tldextract.extract(url)
        domain = ext.domain or ""
        subdomain = ext.subdomain or ""
        suffix = ext.suffix or ""
        path = parsed.path or ""
        query = parsed.query or ""

        # ── Basic metrics ──────────────────────────────────────────────
        features["url_length"] = float(len(url))
        features["domain_length"] = float(len(domain))
        features["path_length"] = float(len(path))
        features["query_length"] = float(len(query))
        features["tld_length"] = float(len(suffix))
        features["subdomain_count"] = float(len([s for s in subdomain.split(".") if s]))

        # ── Character analysis ─────────────────────────────────────────
        n = max(len(url), 1)
        digits = sum(c.isdigit() for c in url)
        letters = sum(c.isalpha() for c in url)
        upper = sum(c.isupper() for c in url)
        structural = set("/:.-_?=&#@%+~")
        special = sum(1 for c in url if not c.isalnum() and c not in structural)

        features["digit_ratio"] = round(digits / n, 6)
        features["letter_ratio"] = round(letters / n, 6)
        features["special_char_ratio"] = round(special / n, 6)
        features["uppercase_ratio"] = round(upper / n, 6)

        # ── Count features ─────────────────────────────────────────────
        features["num_dots"] = float(url.count("."))
        features["num_hyphens"] = float(url.count("-"))
        features["num_underscores"] = float(url.count("_"))
        features["num_slashes"] = float(url.count("/"))
        features["num_equals"] = float(url.count("="))
        features["num_ampersands"] = float(url.count("&"))
        features["num_at_signs"] = float(url.count("@"))
        features["num_percent_encoded"] = float(len(re.findall(r"%[0-9a-fA-F]{2}", url)))
        features["num_question_marks"] = float(url.count("?"))

        # ── Structural ─────────────────────────────────────────────────
        features["path_depth"] = float(len([p for p in path.split("/") if p]))
        features["has_port"] = 1.0 if parsed.port is not None else 0.0
        features["is_https"] = 1.0 if url.startswith("https://") else 0.0

        rest_after_scheme = url.split("://", 1)[-1]
        features["has_double_slash_in_path"] = 1.0 if "//" in rest_after_scheme else 0.0
        features["has_at_in_url"] = 1.0 if "@" in url else 0.0

        # ── Entropy ────────────────────────────────────────────────────
        features["url_entropy"] = round(_shannon_entropy(url), 6)
        features["domain_entropy"] = round(_shannon_entropy(domain), 6)

        # ── Detection features ─────────────────────────────────────────
        # IP host
        is_ip = False
        try:
            ipaddress.ip_address(parsed.hostname or "")
            is_ip = True
        except ValueError:
            pass
        features["is_ip_host"] = 1.0 if is_ip else 0.0

        # URL shortener
        full_domain = f"{domain}.{suffix}".lower() if suffix else domain.lower()
        features["is_url_shortener"] = 1.0 if full_domain in URL_SHORTENERS else 0.0

        # Suspicious TLD
        tld_leaf = (suffix or "").split(".")[-1].lower()
        features["suspicious_tld"] = 1.0 if tld_leaf in SUSPICIOUS_TLDS else 0.0

        # Phishing keywords
        url_lower = url.lower()
        kw_count = sum(1 for kw in PHISHING_KEYWORDS if kw in url_lower)
        features["phishing_keyword_count"] = float(min(kw_count, 10))

        # Brand in subdomain
        features["brand_in_subdomain"] = 1.0 if _brand_in_subdomain(subdomain, domain) else 0.0

        # Typosquatting distance
        min_dist = _min_brand_distance(domain) if domain else 999
        features["typosquat_min_distance"] = float(min(min_dist, 20))

        # Homoglyphs
        features["homoglyph_count"] = float(_count_homoglyphs(parsed.hostname or ""))

        # Digit ratio in domain (DGA indicator)
        if domain:
            dom_digits = sum(c.isdigit() for c in domain)
            features["digit_in_domain_ratio"] = round(dom_digits / len(domain), 6)
        else:
            features["digit_in_domain_ratio"] = 0.0

    except Exception:
        for k in FEATURE_NAMES:
            features.setdefault(k, 0.0)

    values = [features.get(k, 0.0) for k in FEATURE_NAMES]
    return values, FEATURE_NAMES
