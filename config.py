import os

# ---------------------------------------------------------------------------
# API Keys (override via env vars in production — NEVER commit real keys)
# ---------------------------------------------------------------------------
VIRUSTOTAL_API_KEY = os.getenv(
    "VIRUSTOTAL_API_KEY",
    "58683b20919294b62e9d88c2dfe60d0fec3ced79d2f146bcb1d4d0d066f2264d",
)
GOOGLE_SAFE_BROWSING_KEY = os.getenv(
    "GOOGLE_SAFE_BROWSING_KEY",
    "AIzaSyAsWyzodvQvwpkfEMC9PlmE9WUmNP9y-gI",
)

# ---------------------------------------------------------------------------
# Feature config  (URL-level only — loaded from model at startup)
# ---------------------------------------------------------------------------
# These are set dynamically from the saved model dict in app.py.
# Defined here as fallback so config is importable before app.py runs.
SELECTED_FEATURES = [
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
# Scoring weights
# ---------------------------------------------------------------------------
WEIGHT_ML = 0.55
WEIGHT_EXTERNAL = 0.30
WEIGHT_LSTM = 0.15

THRESHOLD_PHISHING = 70
THRESHOLD_SUSPICIOUS = 40

# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------
CACHE_TTL_SECONDS = 300       # 5 minutes
CACHE_MAX_ENTRIES = 1000

# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------
MAX_HISTORY_ENTRIES = 100

# ---------------------------------------------------------------------------
# Page fetch
# ---------------------------------------------------------------------------
PAGE_FETCH_TIMEOUT = 6        # seconds
EXTERNAL_API_TIMEOUT = 10     # seconds
