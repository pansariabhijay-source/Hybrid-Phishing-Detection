"""
Retrain PhishGuard RF model using URL-level features only.

Key design decision: the original model used content features (LineOfCode,
NoOfSelfRef, etc.) that dominate feature importance but are 0 at runtime
whenever the page is unreachable. This made the model output ~0% for most
URLs. This script trains a new model using only features computable from the
URL string itself — no network calls, no page fetch — so training and
inference use exactly the same computation.
"""

import csv
import re
import math
import time
import warnings
import joblib
from collections import Counter
from urllib.parse import urlparse

import tldextract

warnings.filterwarnings("ignore")

# ---------------------------------------------------------------------------
# Feature definition (must stay in sync with utils/feature_extraction.py)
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


# ---------------------------------------------------------------------------
# Levenshtein (pure Python, no deps)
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
# Feature extraction (URL-level only, no network)
# ---------------------------------------------------------------------------

def extract_url_features(url: str) -> list:
    f = {}
    try:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        parsed = urlparse(url)
        ext    = tldextract.extract(url)
        domain  = ext.domain or ""
        subdomain = ext.subdomain or ""
        suffix  = ext.suffix or ""
        url_lower = url.lower()

        f["IsHTTPS"]    = 1 if url.startswith("https://") else 0
        f["URLLength"]  = len(url)
        f["DomainLength"] = len(domain)
        f["IsDomainIP"] = 1 if re.search(r"\d+\.\d+\.\d+\.\d+", domain) else 0

        subs = [s for s in subdomain.split(".") if s]
        f["NoOfSubDomain"] = len(subs)

        f["HasAtSign"] = 1 if "@" in url else 0

        path = parsed.path or ""
        rest_after_scheme = url.split("://", 1)[-1]
        f["HasDoubleSlashInPath"] = 1 if "//" in rest_after_scheme else 0
        f["HasHyphenInDomain"]    = 1 if "-" in domain else 0

        digits  = sum(c.isdigit() for c in url)
        letters = sum(c.isalpha() for c in url)
        # special = punctuation chars that aren't structural URL chars
        structural = set("/:.-_?=&#@%+~")
        special_chars = sum(1 for c in url if not c.isalnum() and c not in structural)

        n = max(len(url), 1)
        f["DegitRatioInURL"]  = round(digits / n, 4)
        f["LetterRatioInURL"] = round(letters / n, 4)
        f["SpecialCharRatio"] = round(special_chars / n, 4)

        f["NoOfDots"]       = url.count(".")
        f["NoOfHyphens"]    = url.count("-")
        f["NoOfUnderscores"] = url.count("_")
        f["NoOfQMarks"]     = url.count("?")
        f["NoOfAmpersands"] = url.count("&")
        f["NoOfEquals"]     = url.count("=")
        f["URLDepth"]       = len([p for p in path.split("/") if p])
        f["PathLength"]     = len(path)
        f["TLDLength"]      = len(suffix)
        f["IsSuspiciousTLD"] = 1 if (suffix or "").split(".")[-1].lower() in SUSPICIOUS_TLDS else 0
        f["HasIPv4"]        = 1 if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", url) else 0
        f["HasPort"]        = 1 if parsed.port is not None else 0

        # Typosquatting index: LOW = suspicious (close to a brand), HIGH = original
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

        f["Bank"]           = 1 if any(k in url_lower for k in BANK_KEYWORDS) else 0
        f["Crypto"]         = 1 if any(k in url_lower for k in CRYPTO_KEYWORDS) else 0
        f["HasLoginKeyword"]  = 1 if any(k in url_lower for k in LOGIN_KEYWORDS) else 0
        f["HasVerifyKeyword"] = 1 if any(k in url_lower for k in VERIFY_KEYWORDS) else 0

    except Exception:
        for k in URL_FEATURE_NAMES:
            f.setdefault(k, 0)

    return [f.get(k, 0) for k in URL_FEATURE_NAMES]


# ---------------------------------------------------------------------------
# Load dataset
# ---------------------------------------------------------------------------

def load_dataset(csv_path: str):
    print(f"Reading {csv_path}...")
    urls, labels = [], []
    with open(csv_path, encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            url = row.get("URL", "").strip()
            lbl = row.get("label", "").strip()
            if url and lbl in ("0", "1"):
                urls.append(url)
                labels.append(int(lbl))
    print(f"  Loaded {len(urls):,} rows  (phishing={sum(labels):,}, legit={len(labels)-sum(labels):,})")
    return urls, labels


# ---------------------------------------------------------------------------
# Feature matrix
# ---------------------------------------------------------------------------

def build_matrix(urls: list, batch_size: int = 5000) -> list:
    print(f"Computing {len(URL_FEATURE_NAMES)} URL features for {len(urls):,} rows…")
    t0 = time.perf_counter()
    X = []
    for i, url in enumerate(urls):
        X.append(extract_url_features(url))
        if (i + 1) % batch_size == 0:
            elapsed = time.perf_counter() - t0
            rate    = (i + 1) / elapsed
            remain  = (len(urls) - i - 1) / rate
            print(f"  {i+1:>7,} / {len(urls):,}  ({rate:.0f} urls/s  ~{remain:.0f}s left)")
    print(f"  Done in {time.perf_counter()-t0:.1f}s")
    return X


# ---------------------------------------------------------------------------
# Train
# ---------------------------------------------------------------------------

def train(X_tr, y_tr, X_te, y_te):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.metrics import accuracy_score, roc_auc_score, classification_report

    print("\nTraining RandomForest (n=300, calibrated)…")
    t0 = time.perf_counter()

    rf = RandomForestClassifier(
        n_estimators   = 300,
        max_depth       = 25,
        min_samples_leaf = 2,
        max_features    = "sqrt",
        n_jobs          = -1,
        random_state    = 42,
        class_weight    = "balanced",
    )

    # Platt calibration for reliable probability estimates
    model = CalibratedClassifierCV(rf, method="sigmoid", cv=3)
    model.fit(X_tr, y_tr)
    print(f"  Trained in {time.perf_counter()-t0:.1f}s")

    preds = model.predict(X_te)
    probs = model.predict_proba(X_te)[:, 1]
    acc   = accuracy_score(y_te, preds)
    auc   = roc_auc_score(y_te, probs)

    print(f"\n  Accuracy : {acc*100:.2f}%")
    print(f"  ROC-AUC  : {auc:.4f}")
    print("\n  Classification report:")
    print(classification_report(y_te, preds, target_names=["Legit", "Phishing"]))

    # Feature importances (from the base RF inside calibrator)
    try:
        base_rf = model.calibrated_classifiers_[0].estimator
        imp = sorted(zip(URL_FEATURE_NAMES, base_rf.feature_importances_),
                     key=lambda x: -x[1])
        print("  Top-10 feature importances:")
        for feat, val in imp[:10]:
            print(f"    {feat:<28} {val:.4f}")
    except Exception:
        pass

    return model


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys

    try:
        from sklearn.model_selection import train_test_split
        import numpy as np
    except ImportError:
        print("ERROR: scikit-learn not installed. Run:  pip3 install scikit-learn numpy")
        sys.exit(1)

    csv_path = "data/phishing_dataset.csv"
    out_path = "optimized_model.pkl"

    urls, labels = load_dataset(csv_path)

    print(f"\nBuilding feature matrix…")
    X = build_matrix(urls)
    X = np.array(X, dtype=np.float32)
    y = np.array(labels, dtype=np.int32)

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"\nTrain: {len(X_tr):,}   Test: {len(X_te):,}")

    model = train(X_tr, y_tr, X_te, y_te)

    joblib.dump({"model": model, "features": URL_FEATURE_NAMES}, out_path)
    print(f"\nSaved → {out_path}")
    print(f"Feature list ({len(URL_FEATURE_NAMES)}):")
    print("  " + ", ".join(URL_FEATURE_NAMES))
