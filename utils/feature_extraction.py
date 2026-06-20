"""
Feature extractor — two layers:

  1. extract_url_features(url)  →  31 URL-level features (instant, no network)
     These are the features the RF model was trained on.  Identical computation
     to train_url_model.py so training and inference always agree.

  2. extract_features(url)  →  above + optional page-content features
     Content features are NOT fed to the ML model, but are used by the
     scoring engine (threat_summary, page-unavailability detection, etc.).
"""

import re
import math
import warnings
import requests
import tldextract
from urllib.parse import urlparse
from collections import Counter

warnings.filterwarnings("ignore")

# ---------------------------------------------------------------------------
# Constants  (must stay in sync with train_url_model.py)
# ---------------------------------------------------------------------------

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "pw", "top", "xyz", "cn", "ru",
    "info", "biz", "work", "click", "loan", "win", "racing", "party",
    "faith", "download", "review", "trade", "date", "accountant",
    "stream", "gdn", "men", "bid", "website", "site", "online", "tech",
}

BANK_KEYWORDS = {
    "bank", "secure", "account", "login", "signin", "verify", "update",
    "confirm", "billing", "paypal", "ebay", "amazon", "apple", "invoice",
    "password", "credential", "financial", "transfer", "wire", "chase",
    "wellsfargo", "citibank", "hsbc", "barclays", "natwest",
}
CRYPTO_KEYWORDS = {
    "bitcoin", "btc", "ethereum", "eth", "crypto", "wallet",
    "blockchain", "coin", "defi", "nft", "binance", "metamask",
}
LOGIN_KEYWORDS  = {"login", "signin", "sign-in", "logon", "log-in", "auth"}
VERIFY_KEYWORDS = {"verify", "validate", "secure", "confirm", "support", "update"}

POPULAR_BRANDS = [
    "google", "facebook", "amazon", "apple", "microsoft", "paypal",
    "netflix", "instagram", "twitter", "linkedin", "yahoo", "youtube",
    "github", "ebay", "dropbox", "chase", "wellsfargo", "bankofamerica",
    "citibank", "americanexpress", "irs", "usps", "fedex", "ups",
    "spotify", "tiktok", "snapchat", "pinterest", "reddit", "whatsapp",
    "telegram", "discord", "steam", "adobe", "salesforce", "oracle",
]

URL_FEATURE_NAMES = [
    "IsHTTPS", "URLLength", "DomainLength", "IsDomainIP", "NoOfSubDomain",
    "HasAtSign", "HasDoubleSlashInPath", "HasHyphenInDomain",
    "DegitRatioInURL", "LetterRatioInURL", "SpecialCharRatio",
    "NoOfDots", "NoOfHyphens", "NoOfUnderscores", "NoOfQMarks",
    "NoOfAmpersands", "NoOfEquals", "URLDepth",
    "TLDLength", "IsSuspiciousTLD", "HasIPv4",
    "URLSimilarityIndex", "CharContinuationRate", "URLCharProb", "ObfuscationRatio",
    "Bank", "Crypto", "HasLoginKeyword", "HasVerifyKeyword",
    "HasPort", "PathLength",
]

_FETCH_TIMEOUT  = 6
_ROBOTS_TIMEOUT = 3
_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _lev(s1: str, s2: str) -> int:
    if len(s1) < len(s2):
        return _lev(s2, s1)
    if not s2:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for c1 in s1:
        curr = [prev[0] + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[-1]


# ---------------------------------------------------------------------------
# Layer 1 — URL features (no network, identical to training)
# ---------------------------------------------------------------------------

def extract_url_features(url: str) -> dict:
    """
    Returns a dict of 31 URL-level features.
    MUST produce the same values as train_url_model.py:extract_url_features().
    """
    f: dict = {}
    try:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        parsed    = urlparse(url)
        ext       = tldextract.extract(url)
        domain    = ext.domain or ""
        subdomain = ext.subdomain or ""
        suffix    = ext.suffix or ""
        url_lower = url.lower()

        f["IsHTTPS"]      = 1 if url.startswith("https://") else 0
        f["URLLength"]    = len(url)
        f["DomainLength"] = len(domain)
        f["IsDomainIP"]   = 1 if re.search(r"\d+\.\d+\.\d+\.\d+", domain) else 0

        subs = [s for s in subdomain.split(".") if s]
        f["NoOfSubDomain"] = len(subs)

        f["HasAtSign"] = 1 if "@" in url else 0

        path             = parsed.path or ""
        rest_after_scheme = url.split("://", 1)[-1]
        f["HasDoubleSlashInPath"] = 1 if "//" in rest_after_scheme else 0
        f["HasHyphenInDomain"]    = 1 if "-" in domain else 0

        digits  = sum(c.isdigit() for c in url)
        letters = sum(c.isalpha() for c in url)
        structural = set("/:.-_?=&#@%+~")
        special    = sum(1 for c in url if not c.isalnum() and c not in structural)

        n = max(len(url), 1)
        f["DegitRatioInURL"]  = round(digits / n, 4)
        f["LetterRatioInURL"] = round(letters / n, 4)
        f["SpecialCharRatio"] = round(special / n, 4)

        f["NoOfDots"]        = url.count(".")
        f["NoOfHyphens"]     = url.count("-")
        f["NoOfUnderscores"] = url.count("_")
        f["NoOfQMarks"]      = url.count("?")
        f["NoOfAmpersands"]  = url.count("&")
        f["NoOfEquals"]      = url.count("=")
        f["URLDepth"]        = len([p for p in path.split("/") if p])
        f["PathLength"]      = len(path)
        f["TLDLength"]       = len(suffix)
        f["IsSuspiciousTLD"] = 1 if (suffix or "").split(".")[-1].lower() in SUSPICIOUS_TLDS else 0
        f["HasIPv4"]         = 1 if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", url) else 0
        f["HasPort"]         = 1 if parsed.port is not None else 0

        # Typosquatting index — LOW = suspicious (domain close to a brand)
        if domain:
            max_sim = max(
                (1 - _lev(domain.lower(), brand) / max(len(domain), len(brand), 1)) * 100
                for brand in POPULAR_BRANDS
            )
            f["URLSimilarityIndex"] = round(max(100.0 - max_sim, 0.0), 2)
        else:
            f["URLSimilarityIndex"] = 50.0

        # Consecutive character repetition
        if len(url) >= 2:
            pairs = len(url) - 1
            same  = sum(url[i] == url[i + 1] for i in range(pairs))
            f["CharContinuationRate"] = round(same / pairs, 6)
        else:
            f["CharContinuationRate"] = 0.0

        # Shannon entropy (normalised)
        freq  = Counter(url)
        total = len(url)
        ent   = -sum((c / total) * math.log2(c / total) for c in freq.values())
        f["URLCharProb"] = round(min(ent / 6.57, 1.0), 6)

        # Obfuscation: percent-encoding + @ signs
        pct = len(re.findall(r"%[0-9a-fA-F]{2}", url))
        f["ObfuscationRatio"] = round(min((pct + url.count("@") * 3) / n, 1.0), 6)

        f["Bank"]             = 1 if any(k in url_lower for k in BANK_KEYWORDS) else 0
        f["Crypto"]           = 1 if any(k in url_lower for k in CRYPTO_KEYWORDS) else 0
        f["HasLoginKeyword"]  = 1 if any(k in url_lower for k in LOGIN_KEYWORDS) else 0
        f["HasVerifyKeyword"] = 1 if any(k in url_lower for k in VERIFY_KEYWORDS) else 0

    except Exception:
        for k in URL_FEATURE_NAMES:
            f.setdefault(k, 0)

    return f


# ---------------------------------------------------------------------------
# Layer 2 — Page content features (supplementary, not fed to ML model)
# ---------------------------------------------------------------------------

def _fetch_page(url: str):
    try:
        resp = requests.get(
            url, timeout=_FETCH_TIMEOUT, headers=_HEADERS,
            allow_redirects=True, verify=False, stream=False,
        )
        ct = resp.headers.get("Content-Type", "")
        if "text" not in ct and "html" not in ct:
            return None, resp.history, resp.url
        content = resp.content[:512_000].decode("utf-8", errors="replace")
        return content, resp.history, resp.url
    except Exception:
        return None, [], url


def _page_features(html: str, soup, domain: str, base_netloc: str, redirects: list, orig_ext) -> dict:
    lines = html.splitlines()
    f: dict = {
        "LineOfCode":        len(lines),
        "LargestLineLength": max((len(l) for l in lines), default=0),
    }

    import re as _re
    title_tag  = soup.find("title")
    title_text = title_tag.get_text(strip=True).lower() if title_tag else ""
    f["HasTitle"] = 1 if title_text else 0
    f["DomainTitleMatchScore"] = round(
        (1 - _lev(domain.lower(), title_text[:len(domain)]) / max(len(domain), 1)) * 100, 2
    ) if (title_text and domain) else 0

    viewport = soup.find("meta", attrs={"name": _re.compile("viewport", _re.I)})
    f["IsResponsive"] = 1 if viewport else 0

    f["HasCopyrightInfo"] = 1 if _re.search(r"copyright|©", html, _re.I) else 0

    css_links = soup.find_all("link", rel=lambda r: r and "stylesheet" in (r if isinstance(r, list) else [r]))
    f["NoOfCSS"]    = len(css_links)
    f["NoOfJS"]     = len(soup.find_all("script", src=True))
    f["NoOfiFrame"] = len(soup.find_all("iframe"))

    has_ext_form = 0
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        if action.startswith("http") and base_netloc not in action.lower():
            has_ext_form = 1
            break
    f["HasExternalFormSubmit"] = has_ext_form

    self_refs = empty_refs = 0
    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href or href in ("#", "javascript:void(0)", "javascript:;", "javascript:"):
            empty_refs += 1
        elif href.startswith("/") or base_netloc in href:
            self_refs += 1
    f["NoOfSelfRef"]   = self_refs
    f["NoOfEmptyRef"]  = empty_refs

    f["NoOfURLRedirect"]  = len(redirects)
    self_redirects = sum(1 for r in redirects if tldextract.extract(r.url).domain == domain)
    f["NoOfSelfRedirect"] = self_redirects

    return f


def _default_page_features() -> dict:
    return {
        "LineOfCode": 0, "LargestLineLength": 0, "HasTitle": 0,
        "DomainTitleMatchScore": 0, "IsResponsive": 0, "HasCopyrightInfo": 0,
        "NoOfCSS": 0, "NoOfJS": 0, "NoOfiFrame": 0, "HasExternalFormSubmit": 0,
        "NoOfSelfRef": 0, "NoOfEmptyRef": 0, "NoOfURLRedirect": 0, "NoOfSelfRedirect": 0,
        "Robots": 0,
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_features(url: str) -> dict:
    """
    Returns URL features (fed to RF model) + page-content features (used by
    scoring engine for domain-age / content-availability signals).
    """
    features = extract_url_features(url)

    # Page content (best-effort; failures silently set defaults)
    html, redirects, final_url = _fetch_page(url)
    if html:
        try:
            from bs4 import BeautifulSoup
            try:
                soup = BeautifulSoup(html, "lxml")
            except Exception:
                soup = BeautifulSoup(html, "html.parser")

            ext  = tldextract.extract(url)
            parsed = urlparse(url)
            base_netloc = f"{ext.domain}.{ext.suffix}".lower()

            page_f = _page_features(html, soup, ext.domain or "", base_netloc, redirects, ext)

            # Robots.txt
            try:
                r = requests.get(
                    f"{parsed.scheme}://{parsed.netloc}/robots.txt",
                    timeout=_ROBOTS_TIMEOUT, headers={"User-Agent": "PhishGuard/2.0"},
                    verify=False,
                )
                page_f["Robots"] = 1 if r.status_code == 200 and r.text.strip() else 0
            except Exception:
                page_f["Robots"] = 0

            features.update(page_f)
        except Exception:
            features.update(_default_page_features())
    else:
        features.update(_default_page_features())

    return features
