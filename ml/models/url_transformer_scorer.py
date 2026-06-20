"""
URL Transformer Scorer — Zero-shot, no training required.

Architecture:
  URL text
    → Character-level n-gram TF-IDF (subword-like tokenisation)
    → Cosine similarity to phishing / legitimate prototype clusters
    → Combine with hand-crafted heuristic score
    → Final phishing probability [0, 1]

Why this works without training data:
  Phishing URLs have characteristic n-gram distributions — high frequency of
  words like "login", "secure", "verify", digits substituted for letters, and
  suspicious TLDs — that differ systematically from legitimate URLs.
  Character trigrams + TF-IDF capture this without supervision.
"""
from __future__ import annotations

import math
import re
import unicodedata
from functools import lru_cache
from typing import NamedTuple

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.preprocessing import normalize


# ── Prototype URL sets ────────────────────────────────────────────────────────

_PHISHING_PROTOTYPES = [
    # Typosquatting + digit substitution
    "http://paypa1-login-secure.xyz/account/verify",
    "http://microsofft-login.com/signin",
    "http://g00gle-security-alert.com/review",
    "http://app1e-id-verify.net/confirm",
    "http://amazon-security-update.xyz/login",
    "http://paypai-secure.com/update",
    "http://secure-bank0famerica.com/login",
    "http://netf1ix-account.com/billing",
    "http://faceb00k-login.com/recover",
    "http://icloud-verification.net/unlock",
    # Brand in subdomain
    "http://paypal.account-secure-update.com/login",
    "http://microsoft.login-verify.net/auth",
    "http://apple.account-locked.com/unlock",
    "http://amazon.order-update.xyz/confirm",
    "http://chase.bank-security.com/verify",
    # Suspicious TLD + phishing keywords
    "http://secure-account-verify.tk/update",
    "http://login-password-reset.ml/auth",
    "http://account-confirm-billing.ga/pay",
    "http://verify-identity-now.pw/secure",
    "http://update-billing-info.top/confirm",
    # High entropy / DGA-like
    "http://xk3p9mq2wn.com/a?t=abc123",
    "http://q7n2m8x1p.xyz/redirect",
    "http://3k9pq2mn7.tk/login",
    # Credential phishing patterns
    "http://signin-account.info/banking/login.php",
    "http://secure-login-update.biz/verify.php",
    "http://account-locked-action.click/auth",
    "http://password-reset-required.work/reset",
    "https://phishing-login.xyz/",
    "http://fake-bank-signin.ml/",
    "http://verify-your-paypal.gq/",
    # IP-based
    "http://192.168.1.1/admin/login.php",
    "http://10.0.0.1/secure/bank/login",
    # URL shorteners masking phishing
    "http://bit.ly/paypal-verify-3x9",
    "http://tinyurl.com/secure-login-help",
    # Long URLs with many parameters
    "http://evil.com/secure/verify/account/login/confirm?user=victim&token=abc&redirect=paypal.com",
    # Punycode / internationalized
    "http://xn--pple-43d.com/id",
    "http://xn--googl-xya.com/signin",
]

_LEGIT_PROTOTYPES = [
    "https://www.google.com/search?q=python",
    "https://www.microsoft.com/en-us/windows",
    "https://www.apple.com/iphone",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.paypal.com/us/signin",
    "https://www.facebook.com/login",
    "https://github.com/openai/gpt-4",
    "https://stackoverflow.com/questions/12345",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.wikipedia.org/wiki/Phishing",
    "https://www.netflix.com/browse",
    "https://twitter.com/home",
    "https://www.linkedin.com/in/someone",
    "https://www.reddit.com/r/netsec",
    "https://www.cloudflare.com/learning",
    "https://docs.python.org/3/library",
    "https://en.wikipedia.org/wiki/Machine_learning",
    "https://www.nist.gov/cybersecurity",
    "https://www.cisa.gov/news-events",
    "https://www.bankofamerica.com/online-banking",
    "https://chase.com/personal/checking-accounts",
    "https://www.wellsfargo.com/online-banking",
    "https://login.microsoftonline.com/",
    "https://accounts.google.com/signin",
    "https://appleid.apple.com/sign-in",
    "https://www.ebay.com/sch/i.html",
    "https://www.instagram.com/explore",
    "https://www.twitch.tv/directory",
    "https://store.steampowered.com/app",
    "https://www.dropbox.com/home",
    "https://drive.google.com/drive/my-drive",
    "https://mail.google.com/mail/u/0",
    "https://outlook.live.com/mail",
    "https://www.adobe.com/products/photoshop",
    "https://www.spotify.com/us/account/overview",
    "https://discord.com/channels/@me",
    "https://www.notion.so/workspace",
    "https://slack.com/signin",
    "https://zoom.us/signin",
    "https://trello.com/b/abc123",
]


# ── Tokeniser ─────────────────────────────────────────────────────────────────

def _url_tokenise(url: str) -> str:
    """
    Convert a URL into a sequence of character-level tokens suitable for TF-IDF.
    Splits on non-alphanumeric chars, lowercases, and normalises homoglyphs.
    """
    url = url.lower()
    # Normalise Unicode
    url = unicodedata.normalize("NFKC", url)
    # Split on separators to produce word tokens
    tokens = re.split(r"[/\-_\.\?=&%\+@:#~\[\]\(\)]+", url)
    tokens = [t for t in tokens if len(t) >= 2]
    # Return space-joined so TF-IDF can apply char n-grams
    return " ".join(tokens)


# ── Build vectoriser (singleton) ──────────────────────────────────────────────

@lru_cache(maxsize=1)
def _get_vectoriser_and_prototypes():
    """
    Fits a character-level TF-IDF vectoriser on the prototype corpus and
    returns (vectoriser, phishing_matrix, legit_matrix).
    """
    corpus = [_url_tokenise(u) for u in _PHISHING_PROTOTYPES + _LEGIT_PROTOTYPES]

    vec = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(2, 5),
        max_features=8000,
        sublinear_tf=True,
        min_df=1,
    )
    vec.fit(corpus)

    phish_mat = normalize(vec.transform([_url_tokenise(u) for u in _PHISHING_PROTOTYPES]))
    legit_mat  = normalize(vec.transform([_url_tokenise(u) for u in _LEGIT_PROTOTYPES]))

    return vec, phish_mat, legit_mat


# ── Heuristic features ─────────────────────────────────────────────────────────

_PHISHING_KEYWORDS = re.compile(
    r"(login|signin|verify|secure|account|update|confirm|validate|"
    r"banking|auth|password|credential|billing|payment|suspended|"
    r"unlock|recover|reset|alert|urgent|limited|access|wallet)", re.I
)

_BAD_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "pw", "top", "xyz", "cn", "ru",
    "info", "biz", "work", "click", "loan", "win", "racing", "party",
    "faith", "download", "review", "trade", "date", "stream", "men",
    "bid", "website", "site", "online", "live", "support", "help",
}

_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly",
    "cutt.ly", "short.io", "is.gd",
}


def _heuristic_score(url: str) -> float:
    """Returns 0–1 heuristic phishing probability."""
    score = 0.0

    try:
        import tldextract
        ext = tldextract.extract(url)
        domain  = ext.domain.lower()
        suffix  = ext.suffix.lower()
        subdomain = ext.subdomain.lower()
        full    = f"{domain}.{suffix}"
    except Exception:
        domain = subdomain = suffix = full = ""

    # HTTP
    if not url.startswith("https://"):
        score += 0.08

    # Suspicious TLD
    tld_leaf = suffix.split(".")[-1] if suffix else ""
    if tld_leaf in _BAD_TLDS:
        score += 0.18

    # IP as host
    if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain):
        score += 0.30

    # @ in URL
    if "@" in url:
        score += 0.25

    # Long URL
    score += min(len(url) / 500, 0.12)

    # Phishing keywords in domain/path
    kw_hits = len(_PHISHING_KEYWORDS.findall(url))
    score += min(kw_hits * 0.07, 0.25)

    # Digit ratio in domain
    if domain:
        digits = sum(c.isdigit() for c in domain)
        score += min(digits / max(len(domain), 1) * 0.20, 0.15)

    # High hyphen count
    hyphens = url.count("-")
    score += min(hyphens * 0.04, 0.16)

    # Brand in subdomain (not domain)
    _brands = ["paypal", "microsoft", "google", "apple", "amazon", "chase",
               "bankofamerica", "netflix", "facebook", "instagram", "linkedin",
               "dropbox", "twitter", "adobe", "coinbase", "wellsfargo"]
    for brand in _brands:
        if brand in subdomain and brand not in domain:
            score += 0.35
            break
        if brand in domain and "-" in domain:  # brand embedded in hyphenated domain
            score += 0.22
            break

    # Excessive dots
    score += min(url.count(".") * 0.02, 0.12)

    # Shortener
    if full in _SHORTENERS:
        score += 0.05

    # Entropy (DGA detection)
    if domain:
        freq = {}
        for c in domain:
            freq[c] = freq.get(c, 0) + 1
        entropy = -sum((v / len(domain)) * math.log2(v / len(domain)) for v in freq.values())
        if entropy > 3.5:
            score += 0.12

    return min(score, 1.0)


# ── Main scoring function ──────────────────────────────────────────────────────

class TransformerScore(NamedTuple):
    phishing_probability: float   # 0–1
    tfidf_phish_sim: float
    tfidf_legit_sim: float
    heuristic_score: float
    final_score_0_100: float      # 0–100


def score_url(url: str) -> TransformerScore:
    """
    Score a URL using the character n-gram transformer approach.

    Returns TransformerScore with phishing_probability in [0, 1] and
    final_score_0_100 in [0, 100].
    """
    vec, phish_mat, legit_mat = _get_vectoriser_and_prototypes()

    tok = _url_tokenise(url)
    url_vec = normalize(vec.transform([tok]))

    # Cosine similarity to prototype clusters
    phish_sims = cosine_similarity(url_vec, phish_mat)[0]
    legit_sims  = cosine_similarity(url_vec, legit_mat)[0]

    phish_sim = float(np.percentile(phish_sims, 85))  # top-15% match
    legit_sim  = float(np.percentile(legit_sims,  85))

    # Softmax-like ratio
    denom = phish_sim + legit_sim + 1e-9
    tfidf_phish_prob = phish_sim / denom

    # Heuristic
    h = _heuristic_score(url)

    # Weighted fusion: TF-IDF 55% + heuristic 45%
    prob = 0.55 * tfidf_phish_prob + 0.45 * h

    return TransformerScore(
        phishing_probability=float(prob),
        tfidf_phish_sim=phish_sim,
        tfidf_legit_sim=legit_sim,
        heuristic_score=h,
        final_score_0_100=float(min(prob * 100, 100)),
    )


if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "https://github.com",
        "http://paypa1-login-secure.xyz",
        "http://secure-apple-id-verify.net",
        "http://paypal.evil-domain.com/login",
        "http://192.168.1.1/admin",
        "http://microsofft-login.com/verify",
        "https://login.microsoftonline.com/",
    ]
    for u in test_urls:
        r = score_url(u)
        verdict = "PHISHING" if r.final_score_0_100 > 70 else "SUSPICIOUS" if r.final_score_0_100 > 40 else "SAFE"
        print(f"{verdict:12} {r.final_score_0_100:5.1f}  {u}")
