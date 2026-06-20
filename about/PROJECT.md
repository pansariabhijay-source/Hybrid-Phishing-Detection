# PhishGuard — Complete Project Reference

> **Purpose of this document**: Full, authoritative reference for every layer of the
> PhishGuard phishing-detection system — intended for engineers, AI agents, or anyone who
> needs to understand, extend, debug, or redeploy the project without external assistance.

---

## Table of Contents

1. [Project Summary](#1-project-summary)
2. [Repository Layout](#2-repository-layout)
3. [Architecture Overview](#3-architecture-overview)
4. [Dataset](#4-dataset)
5. [ML Pipeline — Feature Extraction](#5-ml-pipeline--feature-extraction)
6. [ML Pipeline — BPSO Feature Selection](#6-ml-pipeline--bpso-feature-selection)
7. [ML Pipeline — Models](#7-ml-pipeline--models)
8. [ML Pipeline — Scoring Engine](#8-ml-pipeline--scoring-engine)
9. [Backend — Flask Application](#9-backend--flask-application)
10. [Backend — Utility Modules](#10-backend--utility-modules)
11. [Backend — Caching Layer](#11-backend--caching-layer)
12. [External API Integrations](#12-external-api-integrations)
13. [Frontend — Design System](#13-frontend--design-system)
14. [Frontend — Templates](#14-frontend--templates)
15. [Frontend — JavaScript](#15-frontend--javascript)
16. [API Reference](#16-api-reference)
17. [Data Flow — End to End](#17-data-flow--end-to-end)
18. [Configuration Reference](#18-configuration-reference)
19. [Startup & Deployment](#19-startup--deployment)
20. [Known Limitations & Future Work](#20-known-limitations--future-work)

---

## 1. Project Summary

PhishGuard is a **hybrid AI phishing-URL detection system**. Given any URL, it returns a
risk score (0–100) and a three-class verdict (Secure / Suspicious / Phishing) by fusing:

| Layer | Technology | Weight in final score |
|---|---|---|
| Structural ML | Random Forest (26 BPSO features) | 55 % |
| External threat intel | VirusTotal + Google Safe Browsing | 30 % |
| Deep learning | LSTM character-level model | 15 % |

The web interface is a dark-themed single-page-like Flask app (no JavaScript framework —
plain ES2022 + Chart.js). The scanner page shows animated scan-step progress, a doughnut
risk gauge, feature-importance bar chart, and four threat-intelligence cards.

**Tech stack**

| Concern | Technology |
|---|---|
| Web framework | Flask 3.x, Flask-CORS |
| ML inference | scikit-learn (RF), TensorFlow/Keras (LSTM) |
| Feature extraction | tldextract, BeautifulSoup 4, lxml, requests |
| External APIs | VirusTotal v3, Google Safe Browsing v4 |
| Domain info | python-whois, ssl + socket (stdlib) |
| Frontend rendering | Jinja2 templates, Chart.js 4, Font Awesome 6 |
| Fonts | Inter (UI), JetBrains Mono (code/URLs) |
| Python | 3.9+ (developed on 3.11 / 3.13) |

---

## 2. Repository Layout

```
hybrid-phishing-detection/
│
├── app.py                          # Flask application — entry point
├── config.py                       # All tuneable constants and env-var overrides
├── requirements.txt                # Python dependencies (pinned majors)
├── optimized_model.pkl             # Serialised Random Forest (joblib)
│
├── data/
│   └── phishing_dataset.csv        # 235 795-row training corpus (56 columns)
│
├── models/
│   ├── ensemble.py                 # (legacy) standalone RF predict helper
│   ├── pso_feature_selection.py    # (empty) placeholder
│   ├── train_models.py             # (empty) placeholder
│   ├── train_rf.py                 # (legacy) RF training script
│   └── deep_learning/
│       ├── lstm_model.h5           # Trained Keras LSTM weights
│       ├── tokenizer.pkl           # Fitted Keras Tokenizer (char-level)
│       └── lstm_predict.py         # LSTM inference helper
│
├── utils/
│   ├── cache.py                    # Thread-safe TTL in-memory cache
│   ├── feature_extraction.py       # 26-feature extractor (URL + page content)
│   ├── virustotal_check.py         # VirusTotal API v3 wrapper
│   ├── google_safe_browsing.py     # Google Safe Browsing API v4 wrapper
│   ├── ssl_check.py                # SSL certificate inspector
│   ├── whois_lookup.py             # WHOIS domain-age lookup
│   ├── threat_intel.py             # Aggregate threat-summary builder
│   ├── content_analysis.py         # (empty) placeholder
│   └── adversarial_generator.py    # URL mutation generator (research tool)
│
├── bpso_feature_selection.py       # Standalone BPSO feature-selection script
├── train_optimized_model.py        # Standalone RF training script
│
├── static/
│   ├── css/style.css               # Complete dark-theme stylesheet (~700 lines)
│   └── js/main.js                  # Frontend scan logic + Chart.js rendering
│
├── templates/
│   ├── base.html                   # Navbar + footer shell
│   ├── home.html                   # Landing page
│   └── scanner.html                # URL scanner page
│
└── about/
    └── PROJECT.md                  # ← you are here
```

### What is active vs. legacy/placeholder

| File | Status | Notes |
|---|---|---|
| `app.py` | **Active** | Sole entry point |
| `config.py` | **Active** | All constants here |
| `utils/cache.py` | **Active** | Used by app.py |
| `utils/feature_extraction.py` | **Active** | Full 26-feature extractor |
| `utils/virustotal_check.py` | **Active** | |
| `utils/google_safe_browsing.py` | **Active** | |
| `utils/ssl_check.py` | **Active** | |
| `utils/whois_lookup.py` | **Active** | |
| `utils/threat_intel.py` | **Active** | Summary builder |
| `models/deep_learning/lstm_predict.py` | **Active** (optional) | Needs TensorFlow |
| `models/ensemble.py` | Legacy | Loaded `models/saved_models/rf_model.pkl` which no longer exists |
| `models/pso_feature_selection.py` | Empty placeholder | |
| `models/train_models.py` | Empty placeholder | |
| `utils/content_analysis.py` | Empty placeholder | |
| `bpso_feature_selection.py` | Script (offline) | Run once to select features |
| `train_optimized_model.py` | Script (offline) | Run once to train RF |
| `utils/adversarial_generator.py` | Research util | Not wired into API |

---

## 3. Architecture Overview

```
Browser
  │
  │  GET /            → renders home.html (landing page)
  │  GET /scanner     → renders scanner.html (scan UI)
  │  POST /api/predict → JSON: {url}  →  JSON: full result
  │  GET /api/history  → JSON: last N scans
  │  GET /api/stats    → JSON: aggregate counts
  │  GET /health       → JSON: system status
  │
Flask (app.py)
  │
  ├── Feature Extraction (utils/feature_extraction.py)
  │     ├── URL-level: pure string computation (instant)
  │     └── Content-level: HTTP fetch + BeautifulSoup parse (≤6 s timeout)
  │
  ├── ML Inference
  │     ├── Random Forest  ← optimized_model.pkl
  │     └── LSTM           ← models/deep_learning/lstm_model.h5  (optional)
  │
  ├── External Checks  [ThreadPoolExecutor, 4 workers, ≤10 s timeout each]
  │     ├── VirusTotal API v3
  │     ├── Google Safe Browsing API v4
  │     ├── SSL certificate inspection  (stdlib ssl + socket)
  │     └── WHOIS domain-age           (python-whois)
  │
  ├── Scoring Engine   (inside app.py: api_predict())
  │     └── Weighted blend + hard overrides  →  0-100 risk score
  │
  ├── TTL Cache        (utils/cache.py)
  │     └── Caches full predict result per URL for 300 s
  │
  └── Scan History     (collections.deque, maxlen=100, in-memory)
```

---

## 4. Dataset

**File**: `data/phishing_dataset.csv`

| Property | Value |
|---|---|
| Rows | 235,795 |
| Columns | 56 |
| Label column | `label` |
| Label=1 (phishing) | 134,850 (57.2 %) |
| Label=0 (legitimate) | 100,945 (42.8 %) |
| Missing values | None (pre-cleaned) |

Each row represents one URL. The first column (`FILENAME`) is the source file reference;
`URL` is the raw URL; the remaining 54 columns are pre-computed features; `label` is the
binary target.

The 56 columns include URL-structural features, page-content features (requiring the page
to be pre-fetched), TLD statistics, and external-reputation scores. Not all 56 are used
in inference — BPSO selected 26 (see §6).

---

## 5. ML Pipeline — Feature Extraction

**File**: `utils/feature_extraction.py`

### Entry point

```python
features: dict = extract_features(url: str)
```

Returns a flat dict with **every one of the 26 BPSO-selected keys** guaranteed present,
plus all intermediate URL-level keys. Values are `int` or `float`.

### Two-phase extraction

**Phase 1 — URL-level (pure string, no network)**

Computed instantly from the raw URL string alone:

| Feature | Computation |
|---|---|
| `URLSimilarityIndex` | `max(1 - lev(domain, brand)/max_len) × 100` inverted: `100 − max_sim`. High = original domain. Low = typosquatting. |
| `CharContinuationRate` | `same_adjacent_pairs / (len(url) - 1)`. Higher = more character repetition. |
| `URLCharProb` | Shannon entropy of character distribution, normalised to [0,1] by dividing by log₂(95). |
| `NoOfSubDomain` | Count of non-empty labels in `tldextract.subdomain`. |
| `ObfuscationRatio` | `(percent_encoded_chars + 3×at_signs + 2×extra_double_slashes) / len(url)`, clamped to [0,1]. |
| `NoOfLettersInURL` | Count of `c.isalpha()` chars in full URL. |
| `DegitRatioInURL` | `digit_count / len(url)`. |
| `NoOfAmpersandInURL` | `url.count('&')`. |
| `IsHTTPS` | `1` if `url.startswith('https://')` else `0`. |
| `Bank` | `1` if any bank/finance keyword in lowercased URL, else `0`. Keywords: bank, secure, account, login, signin, verify, update, confirm, billing, paypal, ebay, amazon, apple, invoice, password, credential, financial, transfer, wire. |
| `Crypto` | `1` if any crypto keyword in URL. Keywords: bitcoin, btc, ethereum, eth, crypto, wallet, blockchain, coin, defi, nft, binance, metamask, ledger, trezor. |

**Phase 2 — Content-level (HTTP fetch + HTML parse)**

`requests.get(url, timeout=6)` with a Chrome-like `User-Agent`. Response capped at 512 KB
to protect against huge pages. Parsed with `lxml` (fallback: `html.parser`).

| Feature | Source |
|---|---|
| `LineOfCode` | `len(html.splitlines())` |
| `LargestLineLength` | `max(len(l) for l in html.splitlines())` |
| `HasTitle` | `1` if `<title>` tag has non-empty text |
| `DomainTitleMatchScore` | Levenshtein similarity (0–100) of domain vs title prefix |
| `IsResponsive` | `1` if `<meta name="viewport">` present |
| `HasCopyrightInfo` | `1` if `copyright\|©` found in raw HTML |
| `NoOfCSS` | Count of `<link rel="stylesheet">` tags |
| `NoOfJS` | Count of `<script src="…">` tags |
| `NoOfiFrame` | Count of `<iframe>` tags |
| `HasExternalFormSubmit` | `1` if any `<form action="http…">` points outside the registered domain |
| `NoOfSelfRef` | Count of `<a href>` links pointing to same domain or relative paths |
| `NoOfEmptyRef` | Count of `<a href>` with empty/void values (`#`, `javascript:void(0)`, etc.) |

**Phase 3 — Auxiliary network calls**

| Feature | How |
|---|---|
| `Robots` | `GET /robots.txt` → `1` if status 200 and non-empty body |
| `NoOfURLRedirect` | `len(response.history)` from the page fetch |
| `NoOfSelfRedirect` | Redirects whose domain matches the original domain |

**Content unavailable fallback**

If the page cannot be fetched (domain doesn't exist, timeout, HTTP error), all content
features default to `0`. The scoring engine detects this and adjusts weights accordingly
(see §8).

### Popular domains list (used for URLSimilarityIndex)

```python
['google', 'facebook', 'amazon', 'apple', 'microsoft', 'paypal',
 'netflix', 'instagram', 'twitter', 'linkedin', 'yahoo', 'youtube',
 'github', 'ebay', 'dropbox', 'chase', 'wellsfargo', 'bankofamerica',
 'citibank', 'americanexpress', 'irs', 'usps', 'fedex', 'ups']
```

---

## 6. ML Pipeline — BPSO Feature Selection

**File**: `bpso_feature_selection.py` (offline script, not used at inference time)

Binary Particle Swarm Optimisation is used to select the best subset of features from
the 54 available candidate features in the dataset.

### Algorithm

```
Particles: 10 binary vectors of length n_features
Iterations: 10
Fitness:   RandomForestClassifier accuracy on 20% test split

Velocity update:
  v[i] = v[i] + r1*(pbest[i] - x[i]) + r2*(gbest - x[i])

Position update (sigmoid transfer function):
  sigma = 1 / (1 + exp(-v[i]))
  x[i] = 1 if rand() < sigma else 0
```

Output: 26 features that maximise RF accuracy on the dataset.

### Selected features (in model input order)

```python
SELECTED_FEATURES = [
    'URLSimilarityIndex',   # Typosquatting signal
    'CharContinuationRate', # Character repetition
    'URLCharProb',          # URL entropy
    'NoOfSubDomain',        # Subdomain depth
    'ObfuscationRatio',     # Encoding/obfuscation
    'NoOfLettersInURL',     # Letter count
    'DegitRatioInURL',      # Digit ratio
    'NoOfAmpersandInURL',   # Query param indicator
    'IsHTTPS',              # Protocol safety
    'LineOfCode',           # Page size signal
    'LargestLineLength',    # Minified/obfuscated HTML
    'HasTitle',             # Page legitimacy
    'DomainTitleMatchScore',# Brand-page consistency
    'Robots',               # Crawlable domain
    'IsResponsive',         # Modern legitimate site
    'NoOfURLRedirect',      # Redirect chain depth
    'NoOfSelfRedirect',     # Redirect loops
    'NoOfiFrame',           # Hidden iframe loading
    'HasExternalFormSubmit',# Credential harvesting
    'Bank',                 # Finance keyword
    'Crypto',               # Crypto keyword
    'HasCopyrightInfo',     # Legitimate site indicator
    'NoOfCSS',              # Page complexity
    'NoOfJS',               # Script usage
    'NoOfSelfRef',          # Internal link density
    'NoOfEmptyRef',         # Dead/deceptive links
]
```

### Feature importances (from trained model)

| Rank | Feature | Importance |
|---|---|---|
| 1 | URLSimilarityIndex | 24.54 % |
| 2 | LineOfCode | 22.90 % |
| 3 | NoOfSelfRef | 16.33 % |
| 4 | NoOfJS | 8.36 % |
| 5 | NoOfCSS | 8.29 % |
| 6 | HasCopyrightInfo | 5.80 % |
| 7 | IsHTTPS | 3.45 % |
| 8 | DegitRatioInURL | 2.35 % |
| 9 | NoOfLettersInURL | 2.03 % |
| 10 | LargestLineLength | 1.68 % |
| 11 | DomainTitleMatchScore | 1.46 % |
| 12–26 | (remaining) | < 1 % each |

The top 3 features (URLSimilarityIndex, LineOfCode, NoOfSelfRef) account for 63.8 % of
the model's decision weight. This explains the model's weakness when the page is
unreachable (LineOfCode and NoOfSelfRef collapse to 0).

---

## 7. ML Pipeline — Models

### 7.1 Random Forest (primary)

**File**: `optimized_model.pkl` (joblib-serialised `sklearn.ensemble.RandomForestClassifier`)

| Hyperparameter | Value |
|---|---|
| `n_estimators` | 100 |
| `max_depth` | None (fully grown) |
| `min_samples_split` | 2 |
| `min_samples_leaf` | 1 |
| `max_features` | `'sqrt'` |
| `n_features_in_` | 26 |
| Classes | `[0, 1]` (0 = legitimate, 1 = phishing) |

**Training script**: `train_optimized_model.py`

```python
# Simplified: what train_optimized_model.py does
data = pd.read_csv("data/phishing_dataset.csv")
X = data[SELECTED_FEATURES]
y = data["label"]
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
model = RandomForestClassifier()
model.fit(X_train, y_train)
joblib.dump(model, "optimized_model.pkl")
```

**Inference** (inside `app.py`):

```python
vec = [features_dict.get(f, 0) for f in SELECTED_FEATURES]  # ordered list
prob = model.predict_proba([vec])[0][1]                      # P(phishing)
ml_score = round(prob * 100, 2)                              # 0.0–100.0
```

### 7.2 LSTM (secondary, optional)

**Files**:
- `models/deep_learning/lstm_model.h5` — Keras model weights
- `models/deep_learning/tokenizer.pkl` — character-level Keras Tokenizer
- `models/deep_learning/lstm_predict.py` — inference wrapper

**Architecture**: Character-level sequence model. Each URL is tokenised at the character
level, padded/truncated to `max_len=200`, fed through an LSTM layer, sigmoid output.

**Inference**:

```python
def predict_lstm(url: str) -> float:
    seq = tokenizer.texts_to_sequences([url])
    padded = pad_sequences(seq, maxlen=200)
    prediction = model.predict(padded, verbose=0)[0][0]
    return float(prediction * 100)   # 0.0–100.0
```

**Dependency**: TensorFlow ≥ 2.15. If TensorFlow is not installed, the app continues with
`lstm_score` fixed at `50.0` (neutral). This is logged as a WARNING at startup.

**Training script**: `models/deep_learning/train_lstm.py` (not modified, original code).

---

## 8. ML Pipeline — Scoring Engine

**Location**: `api_predict()` in `app.py` (lines ~110–150 approx.)

### Step 1 — External score (0–100)

```
if GSB status == "Malicious":    external_score = 100
elif VT malicious > 0:           external_score = min(malicious * 15, 95)
elif VT suspicious > 0:          external_score = min(suspicious * 8,  50)
else:                            external_score = 0
```

### Step 2 — Content-availability detection

If `LineOfCode == 0 AND HasTitle == 0`, the page was unreachable. In this case the RF
model is unreliable (all content features are 0). The weights are shifted:

| Scenario | w_ml | w_ext | w_lstm | baseline |
|---|---|---|---|---|
| Page fetchable | 0.55 | 0.30 | 0.15 | 0 |
| Page unreachable | 0.25 | 0.55 | 0.20 | 4 |
| Page unreachable + no HTTPS + bad SSL | 0.25 | 0.55 | 0.20 | 8 |

### Step 3 — Weighted blend

```
risk = w_ml × ml_score + w_ext × external_score + w_lstm × lstm_score + baseline
risk = clamp(risk, 0, 100)
```

### Step 4 — Hard overrides (authoritative external signals)

```
if GSB status == "Malicious":  risk = max(risk, 85.0)
if VT malicious >= 5:          risk = max(risk, 80.0)
```

### Step 5 — Classification thresholds

| Risk score | Label |
|---|---|
| ≥ 70 | Phishing |
| ≥ 40 | Suspicious |
| < 40 | Secure |

Thresholds are defined in `config.py` as `THRESHOLD_PHISHING = 70`, `THRESHOLD_SUSPICIOUS = 40`.

---

## 9. Backend — Flask Application

**File**: `app.py`

### Startup

1. Loads `optimized_model.pkl` via `joblib.load()`. Logs INFO or ERROR.
2. Attempts `from models.deep_learning.lstm_predict import predict_lstm`. If TensorFlow is
   absent, `lstm_available = False` and LSTM score is fixed at 50.0.
3. Imports `config` for all constants.
4. Flask app is created with `CORS(app, resources={r"/api/*": {"origins": "*"}})`.

### Routes

| Method | Path | Description |
|---|---|---|
| GET | `/` | Renders `home.html` |
| GET | `/scanner` | Renders `scanner.html` |
| POST | `/api/predict` | Main scan endpoint |
| GET | `/api/history` | Last N scan summaries |
| GET | `/api/stats` | Aggregate counts |
| GET | `/health` | System status check |

### `/api/predict` flow

```
1. Parse JSON body → extract "url"
2. Validate: non-empty, ≤ 2048 chars
3. Normalise: prepend "https://" if no scheme
4. Cache lookup (TTL 300 s) → return cached if hit
5. extract_features(url)   — may take up to 6 s (page fetch)
6. ml_score(features)      — instant (RF predict_proba)
7. lstm_score(url)         — instant if TF loaded
8. Parallel external checks via ThreadPoolExecutor(max_workers=4):
     ├── check_virustotal(url)         — ≤ 10 s
     ├── check_google_safe_browsing(url) — ≤ 10 s
     ├── check_ssl(url)               — ≤ 5 s
     └── get_domain_age(url)          — ≤ 20 s
9. Scoring engine (§8)
10. Build threat_summary via build_threat_summary()
11. Assemble full JSON response
12. Append summary to _history deque
13. Cache full response
14. Return JSON
```

### Execution model

`app.run(threaded=True)` — Flask handles concurrent requests in separate threads. The
`ThreadPoolExecutor` inside each request runs 4 external calls in parallel, cutting wall
time from ~40 s (sequential) to ~10 s (parallel).

### Logging

`logging.basicConfig` at INFO level with format `timestamp | LEVEL | phishguard | message`.
All significant events are logged: model load, scan results (URL, verdict, scores, timing),
LSTM failures, and exceptions.

### In-memory state

```python
_history: deque = deque(maxlen=100)   # last 100 scan summaries (lightweight)
cache: TTLCache                        # shared singleton from utils/cache.py
```

Both are process-scoped. Restarting the server resets them. For persistence, replace with
Redis or a database.

---

## 10. Backend — Utility Modules

### `utils/feature_extraction.py`

See §5 for full detail. Public API: `extract_features(url: str) -> dict`.

### `utils/virustotal_check.py`

Calls VirusTotal API v3: `GET /api/v3/urls/{base64_url_id}`.

Returns:
```json
{
  "malicious": 0,
  "suspicious": 0,
  "harmless": 63,
  "undetected": 29
}
```
On 404 (URL not yet analysed): returns `{"malicious":0, "suspicious":0, ..., "note":"Not analysed"}`.
On error/timeout: returns `{"error": "<message>"}`.

### `utils/google_safe_browsing.py`

Calls Google Safe Browsing API v4: `POST /v4/threatMatches:find`.

Checks for: `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`,
`POTENTIALLY_HARMFUL_APPLICATION`.

Returns:
```json
{"status": "Safe" | "Malicious" | "Timeout" | "Error",
 "threat_type": "SOCIAL_ENGINEERING" | null,
 "details": [...] | null}
```

### `utils/ssl_check.py`

Opens a TLS socket to port 443 of the hostname extracted by tldextract. Returns:

```json
{"valid": true,
 "status": "Valid SSL",
 "issuer": "DigiCert Inc",
 "expires": "2025-03-15T00:00:00"}
```

On failure: `{"valid": false, "status": "Invalid Certificate"|"No SSL / Unreachable"|"Error: …"}`.
Timeout: 5 seconds.

### `utils/whois_lookup.py`

Calls `whois.whois(domain)`. Strips timezone info before computing `(now - created).days`.

Returns:
```json
{"age_days": 9876,
 "created": "1997-09-15",
 "registrar": "MarkMonitor Inc."}
```

On failure: `{"age_days": null, "created": null, "registrar": null, "error": "…"}`.

### `utils/threat_intel.py`

`build_threat_summary(vt, gsb, ssl, whois, ml_score, lstm_score) -> dict`

Aggregates all check results into:

```json
{
  "threats_found": ["Flagged by 3 VirusTotal engine(s)", "SSL issue: No SSL"],
  "risk_factors":  ["virustotal_malicious", "ssl_invalid"],
  "severity":      "high" | "medium" | "low",
  "total_signals": 2
}
```

`threats_found` is human-readable and rendered verbatim in the UI's threat-signals panel.

### `utils/adversarial_generator.py`

Research utility (not wired into the API). Generates URL variants by character
substitution (`l→1`, `o→0`), appending `-secure`, adding `verify-` subdomains, and
inserting hyphens. Returns a deduplicated list of 5 variants.

---

## 11. Backend — Caching Layer

**File**: `utils/cache.py`

```python
class TTLCache:
    """Thread-safe LRU + TTL in-memory cache."""

    def get(self, key: str) -> Any | None
    def set(self, key: str, value: Any) -> None
    def delete(self, key: str) -> None
    def clear(self) -> None
    def stats(self) -> dict   # {"size": N, "max_size": 1000, "ttl": 300}
```

### Key generation

```python
def make_key(prefix: str, url: str) -> str:
    digest = hashlib.sha256(url.encode()).hexdigest()[:20]
    return f"{prefix}:{digest}"
```

Prefix values used: `predict`, `vt`, `gsb`, `ssl`, `whois`.

### TTL and eviction

- TTL: 300 seconds (5 minutes) — configurable in `config.py` as `CACHE_TTL_SECONDS`.
- Max entries: 1000 — configurable as `CACHE_MAX_ENTRIES`.
- Eviction policy: when full, evicts the entry with the lowest hit count (then oldest).

### Cache hit behaviour

If `cache.get("predict:<digest>")` returns a result, the full response is returned
immediately with `"cached": true` appended. External APIs are not called again.

---

## 12. External API Integrations

### VirusTotal v3

- **Endpoint**: `GET https://www.virustotal.com/api/v3/urls/{url_id}`
- **Authentication**: `x-apikey` header
- **URL ID**: `base64.urlsafe_b64encode(url).strip("=")`
- **API key location**: `config.VIRUSTOTAL_API_KEY` (env: `VIRUSTOTAL_API_KEY`)
- **Rate limit**: Free tier = 4 lookups/min, 500/day
- **Timeout**: 10 seconds

### Google Safe Browsing v4

- **Endpoint**: `POST https://safebrowsing.googleapis.com/v4/threatMatches:find?key=…`
- **API key location**: `config.GOOGLE_SAFE_BROWSING_KEY` (env: `GOOGLE_SAFE_BROWSING_KEY`)
- **Threat types checked**: MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE,
  POTENTIALLY_HARMFUL_APPLICATION
- **Timeout**: 10 seconds

### API key security

Both API keys are hardcoded as fallback values in `config.py` for development convenience.
**In production, set environment variables to override them:**

```bash
export VIRUSTOTAL_API_KEY="your-key-here"
export GOOGLE_SAFE_BROWSING_KEY="your-key-here"
```

The fallback keys in the repository may be rotated. If external checks return errors,
the system degrades gracefully (external_score stays 0).

---

## 13. Frontend — Design System

**File**: `static/css/style.css`

### CSS Variables (Design Tokens)

```css
--bg:          #080d1a   /* deep navy — page background */
--bg-card:     #0f1629   /* card backgrounds */
--bg-card2:    #141e35   /* secondary card / hover states */
--border:      #1e2d4a   /* all borders */
--border-glow: rgba(0,174,255,0.25)  /* focused/active borders */

--text:        #e2e8f0   /* primary text */
--text-muted:  #7a8ba3   /* secondary text, labels */
--text-dim:    #3d5270   /* very faint text, placeholders */

--blue:        #00aaff   /* primary accent */
--blue-dark:   #0066cc   /* button gradients */
--blue-glow:   rgba(0,170,255,0.15)  /* glow backgrounds */
--purple:      #a855f7   /* LSTM score accent */
--teal:        #14b8a6   /* history panel, SSL safe */
--orange:      #f97316   /* hybrid score accent */

--green:       #22c55e   /* Secure verdict */
--yellow:      #eab308   /* Suspicious verdict */
--red:         #ef4444   /* Phishing verdict */
```

### Typography

- **Body / UI**: Inter (Google Fonts), weights 300–800
- **URLs / code / feature names**: JetBrains Mono, weights 400–500

### Component classes

| Class | Description |
|---|---|
| `.card` | Dark card container with border-radius 20px |
| `.btn-primary` | Blue gradient pill button with glow shadow |
| `.btn-ghost` | Transparent button with border |
| `.verdict-banner` | Full-width result banner; modifier classes: `.phishing`, `.suspicious`, `.secure` |
| `.score-card` | Individual score display card; modifiers: `.blue`, `.purple`, `.orange` |
| `.intel-card` | Threat intelligence row card; modifiers: `.safe`, `.danger`, `.warn`, `.neutral` |
| `.intel-badge` | Small status pill inside intel-card |
| `.scan-step` | Progress step row; modifiers: `.active`, `.done` |
| `.history-item` | Sidebar history entry |
| `.bpso-tag` | Monospace pill for a feature name |
| `.toast` | Fixed bottom-right notification |

### Animations

- `fadeSlideIn`: result elements slide down from -8px on appear
- `pulse`: hero badge dot breathes (opacity + scale)
- `spin`: spinner for loading states

### Responsive breakpoints

| Breakpoint | Layout change |
|---|---|
| ≤ 1024px | Scanner panel expands to full width; history panel moves below |
| ≤ 768px | Hero grid becomes single column; demo card hidden; charts stack vertically |
| ≤ 480px | Score cards stack vertically; max-width padding reduced |

---

## 14. Frontend — Templates

### `templates/base.html`

Jinja2 shell inherited by all pages. Provides:
- `<head>` with fonts (Inter, JetBrains Mono), Font Awesome 6, Chart.js 4, custom CSS
- `<nav>` — sticky navbar with brand logo, Home + Scanner links. Active link detection via
  `{% if request.path == '/' %}active{% endif %}`.
- `<main class="main-content">` — max-width 1280px container
- `<footer>` — one-line attribution
- `{% block head %}` — page-specific head content
- `{% block content %}` — page body
- `{% block scripts %}` — page-specific scripts (after main.js)

Loads `static/js/main.js` unconditionally (scanner JS is harmless on home page).

### `templates/home.html`

Landing page. Sections:

1. **Hero** — badge, h1 title with gradient accent, subtitle, two CTAs, live stat numbers
   (fetched from `/api/stats` via inline `<script>`), floating demo scan card.
2. **How It Works** — four-step pipeline diagram (Feature Extraction → ML Ensemble →
   Threat Intel → Hybrid Score).
3. **Detection Framework** — six component cards: LSTM, RF, BPSO, VirusTotal, Google Safe
   Browsing, SSL+WHOIS.
4. **CTA** — call-to-action banner linking to `/scanner`.

The demo card is purely decorative HTML (hardcoded phishing example URL). Not interactive.

### `templates/scanner.html`

Two-column grid layout (`scanner-layout`):

**Left column (`.scan-panel`)** — main scan interface:
- `.scan-card` — URL input + Scan button + sample URL buttons
- `#scanSteps` — 4-step progress animation (hidden until scan starts)
- `#results` — full result display (hidden until scan completes):
  - `#verdictBanner` — coloured verdict with score
  - `.scores-row` — ML / LSTM / Hybrid score cards
  - `.charts-row` — gauge canvas + feature importance chart
  - `.intel-grid` — 4 threat intel cards (SSL, WHOIS, VirusTotal, GSB)
  - `#threatSignalsWrap` — human-readable threat list (hidden if no threats)
  - `.bpso-details` — collapsible `<details>` with all 26 feature tags
  - `.scan-meta` — scan time, timestamp, copy-report button

**Right column (`.history-panel`)** — sticky sidebar:
- Loads `/api/history?limit=20` on page load and after each scan
- Each `.history-item` is clickable — populates the URL input and auto-scans

---

## 15. Frontend — JavaScript

**File**: `static/js/main.js`

All code is in one IIFE-free module using `"use strict"` at the top. No build step, no
framework, no bundler. Runs in all modern browsers (ES2022).

### Module-level state

```javascript
let _riskChart = null;      // Chart.js doughnut instance (destroyed/recreated each scan)
let _featureChart = null;   // Chart.js horizontal bar instance
let _lastResult = null;     // Last API response (used by copyResult())
```

### Functions

| Function | Description |
|---|---|
| `scanURL()` | Entry point. Validates input, calls `/api/predict`, drives step animation, calls `renderResults()`. |
| `runStepAnimation()` | Fires 4 `activateStep(n)` calls at delays [0, 1200, 3000, 6000] ms concurrently with the fetch. Returns `{finish()}` controller. |
| `activateStep(n)` | Adds `.active` class to step N, marks N-1 as `.done`. |
| `completeStep(n)` | Adds `.done` + green check icon to step N. |
| `setScanningState(bool)` | Toggles button disabled state, shows/hides spinner. |
| `showSteps()` / `hideSteps()` | Controls `#scanSteps` visibility and resets step state. |
| `renderResults(data)` | Orchestrates all sub-render functions from API response. |
| `renderGauge(score, cls)` | Creates Chart.js doughnut. Colour: `--green`/`--yellow`/`--red`. Destroys previous instance first. |
| `renderFeatureChart(importance)` | Creates horizontal bar chart of top 10 features by importance. |
| `renderSSL(ssl, fallback)` | Populates SSL intel card. |
| `renderWHOIS(whois)` | Populates domain-age card. Age < 30 days → danger; < 180 days → warn; else safe. |
| `renderVT(vt)` | Populates VirusTotal card. Shows malicious/suspicious/clean counts. |
| `renderGSB(gsb)` | Populates Google Safe Browsing card. |
| `renderThreatSignals(summary)` | Shows/hides `.threat-signal-item` list. |
| `renderBPSO(features)` | Renders `.bpso-tag` chips for all 26 selected features. |
| `loadHistory()` | Fetches `/api/history?limit=20`, renders `.history-item` list. |
| `loadHistoryItem(url)` | Populates input with URL from history and triggers scan. |
| `copyResult()` | Formats `_lastResult` as plain text and writes to clipboard. Shows toast. |
| `showToast(msg, type)` | Bottom-right notification. Types: `success`, `error`, `warn`, `info`. Auto-hides after 3.2 s. |
| `loadSample(url)` | Populates URL input with a sample URL (called by sample buttons). |
| `setText(id, val)` | Safe `textContent` setter. |
| `setIntelCard(id, cls)` | Sets className on an intel card (controls icon colour). |
| `setIntelBadge(id, cls, text)` | Sets className + text on an intel badge. |
| `shortenUrl(url)` | Returns `hostname + pathname` for display, falls back to truncation. |
| `escHtml(str)` | HTML-entity-escapes user-controlled strings before `innerHTML`. |
| `escAttr(str)` | Escapes single quotes for use in inline `onclick` attributes. |

### Scan flow (user perspective)

1. User types URL and presses Enter (or clicks Scan).
2. Button enters disabled/loading state; scan steps appear.
3. Steps 1–4 activate sequentially (faked timer animation).
4. `fetch("/api/predict", {method:"POST", …})` awaits response (2–15 s typical).
5. On response: all steps complete instantly; results animate in.
6. Charts render; intel cards colour-code; BPSO tags appear.
7. History sidebar refreshes.

### Chart.js configuration

**Risk Gauge** (`#riskGauge`, 200×200 px):

```javascript
{type: "doughnut",
 data: [{data: [score, 100-score],
         backgroundColor: [colour, "#1e2d4a"],
         borderWidth: 0, borderRadius: 4}],
 options: {cutout:"78%", rotation:-90, circumference:360,
           animation:{duration:800, easing:"easeOutQuart"}}}
```

The numeric score is shown in `.gauge-center-label` (positioned absolutely over the canvas).

**Feature Importance Bar** (`#featureChart`):

```javascript
{type: "bar", indexAxis: "y",
 data: [top 10 features sorted by importance, scaled ×100 to %],
 scales: {x: {grid dark}, y: {monospace font, no grid}}}
```

---

## 16. API Reference

### POST `/api/predict`

**Request body**:
```json
{"url": "https://example.com"}
```

URL may omit the scheme — the server prepends `https://`. Max length: 2048 chars.

**Response (200)**:
```json
{
  "url":            "https://example.com",
  "prediction":     "Secure",
  "risk_score":     12.5,
  "hybrid_score":   12.5,
  "ml_score":       18.0,
  "lstm_score":     50.0,
  "feature_importance": {
    "URLSimilarityIndex": 0.2454,
    "LineOfCode": 0.2290,
    "...": "..."
  },
  "features": {
    "URLSimilarityIndex": 85.0,
    "CharContinuationRate": 0.12,
    "IsHTTPS": 1,
    "...": "..."
  },
  "ssl": {
    "valid": true,
    "status": "Valid SSL",
    "issuer": "DigiCert Inc",
    "expires": "2025-03-15T00:00:00"
  },
  "ssl_status":     "Valid SSL",
  "domain_age": {
    "age_days": 9876,
    "created":  "1997-09-15",
    "registrar": "MarkMonitor Inc."
  },
  "virustotal": {
    "malicious": 0,
    "suspicious": 0,
    "harmless": 63,
    "undetected": 29
  },
  "google_safe_browsing": {
    "status": "Safe",
    "threat_type": null,
    "details": null
  },
  "threat_summary": {
    "threats_found": [],
    "risk_factors":  [],
    "severity":      "low",
    "total_signals": 0
  },
  "bpso_features":  ["URLSimilarityIndex", "CharContinuationRate", "..."],
  "scan_time_ms":   3241,
  "timestamp":      "2026-06-19T18:30:00.000000+00:00",
  "cached":         false
}
```

**Error responses**:

| Code | Condition |
|---|---|
| 400 | Missing URL or URL > 2048 chars |
| 500 | Unhandled server error (exception message returned) |

### GET `/api/history?limit=20`

Returns array of last N scan summaries (lightweight):
```json
[
  {"url": "https://google.com", "prediction": "Secure",
   "risk_score": 10.2, "timestamp": "…", "scan_time_ms": 2137},
  "..."
]
```

Default limit: 20. Max: 100 (configured via `MAX_HISTORY_ENTRIES`).

### GET `/api/stats`

```json
{"total_scans": 47, "phishing": 12, "suspicious": 8, "secure": 27,
 "cache": {"size": 30, "max_size": 1000, "ttl": 300}}
```

### GET `/health`

```json
{"status": "ok", "rf_model": true, "lstm": false, "cache": {"size": 30, ...}}
```

`lstm: false` means TensorFlow is not installed; LSTM scores default to 50.

---

## 17. Data Flow — End to End

```
User types: "paypal-secure.xyz"
      │
      ▼
[JS] scanURL()
  → sanitise, validate
  → fetch POST /api/predict {url: "https://paypal-secure.xyz"}

      │
      ▼  [Flask: api_predict()]
      │
      ├─ Cache miss → proceed
      │
      ├─ extract_features("https://paypal-secure.xyz")
      │     URL features (instant):
      │       URLSimilarityIndex = 100 - 83.3 = 16.7   ← close to "paypal"
      │       IsHTTPS = 1
      │       Bank = 1                                   ← "paypal" in URL
      │       NoOfSubDomain = 0
      │       ...
      │     Content features (fetch attempt, 6 s timeout):
      │       → domain may not resolve → all content features = 0
      │
      ├─ ml_score([16.7, ..., 1, 0, ...]) → RF → 0.35 → ml_score = 35.0
      │
      ├─ lstm_score("https://paypal-secure.xyz") → 50.0 (no TF)
      │
      ├─ Parallel external checks (max 10 s):
      │     VT:  malicious=2, suspicious=1
      │     GSB: Safe
      │     SSL: No SSL / Unreachable
      │     WHOIS: age_days=3 (brand new)
      │
      ├─ Scoring:
      │     external_score = min(2*15, 95) = 30
      │     content_available = False → w_ml=0.25, w_ext=0.55, w_lstm=0.20, base=8
      │     risk = 0.25*35 + 0.55*30 + 0.20*50 + 8
      │           = 8.75 + 16.5 + 10 + 8 = 43.25
      │     → Suspicious
      │
      ├─ threat_summary:
      │     threats_found: ["Flagged by 2 VirusTotal engine(s)",
      │                     "SSL issue: No SSL / Unreachable",
      │                     "Very new domain (3 days old)"]
      │
      ├─ Cache set
      └─ Return JSON {prediction:"Suspicious", risk_score:43.25, ...}

      │
      ▼  [JS: renderResults(data)]
      ├─ verdictBanner → class="verdict-banner suspicious"
      ├─ verdictLabel  → "SUSPICIOUS"
      ├─ verdictScore  → "43"
      ├─ renderGauge(43.25, "suspicious") → yellow doughnut
      ├─ renderFeatureChart(feature_importance) → horizontal bar
      ├─ renderSSL     → intel-card.warn "No SSL"
      ├─ renderWHOIS   → intel-card.danger "3 days (Very new!)"
      ├─ renderVT      → intel-card.danger "2 malicious engines"
      ├─ renderGSB     → intel-card.safe "Safe"
      ├─ renderThreatSignals → 3 red signal items shown
      ├─ renderBPSO    → 26 monospace tags
      └─ loadHistory() → sidebar updated
```

---

## 18. Configuration Reference

**File**: `config.py` — all values here; no magic numbers elsewhere.

| Constant | Default | Description |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | (hardcoded) | Override via env `VIRUSTOTAL_API_KEY` |
| `GOOGLE_SAFE_BROWSING_KEY` | (hardcoded) | Override via env `GOOGLE_SAFE_BROWSING_KEY` |
| `SELECTED_FEATURES` | list of 26 | BPSO-selected feature names (must match model training order) |
| `WEIGHT_ML` | 0.55 | RF weight in normal scoring |
| `WEIGHT_EXTERNAL` | 0.30 | External API weight in normal scoring |
| `WEIGHT_LSTM` | 0.15 | LSTM weight in normal scoring |
| `THRESHOLD_PHISHING` | 70 | Risk score above which → "Phishing" |
| `THRESHOLD_SUSPICIOUS` | 40 | Risk score above which → "Suspicious" |
| `CACHE_TTL_SECONDS` | 300 | How long to cache full scan results |
| `CACHE_MAX_ENTRIES` | 1000 | Max cache size (LRU eviction beyond this) |
| `MAX_HISTORY_ENTRIES` | 100 | Size of in-memory history deque |
| `PAGE_FETCH_TIMEOUT` | 6 | Seconds to wait for page content |
| `EXTERNAL_API_TIMEOUT` | 10 | Seconds to wait per external API call |

---

## 19. Startup & Deployment

### Development

```bash
# Install dependencies
pip install -r requirements.txt

# (Optional) Install TensorFlow for LSTM support
pip install tensorflow>=2.15.0

# Start server (port 5000; macOS AirPlay uses 5000 — use 5001 if needed)
python app.py

# Or specify port:
python -c "from app import app; app.run(host='0.0.0.0', port=5001)"
```

### Environment variables (production)

```bash
export VIRUSTOTAL_API_KEY="your-real-key"
export GOOGLE_SAFE_BROWSING_KEY="your-real-key"
```

### Production deployment (gunicorn example)

```bash
pip install gunicorn
gunicorn app:app -w 4 -b 0.0.0.0:8080 --timeout 60
```

Use `--timeout 60` because feature extraction can take up to 6 s + external calls ~10 s.
`-w 4` gives 4 worker processes; each can handle concurrent requests via Flask's
`threaded=True` equivalent in gunicorn.

### What the server logs at startup

```
2026-06-19 18:00:00 | INFO     | phishguard | RF model loaded.
2026-06-19 18:00:00 | WARNING  | phishguard | LSTM model unavailable: No module named 'tensorflow'
```

If both models load:
```
2026-06-19 18:00:00 | INFO     | phishguard | RF model loaded.
2026-06-19 18:00:00 | INFO     | phishguard | LSTM model loaded.
```

### File paths that must exist at startup

| File | Required | Effect if missing |
|---|---|---|
| `optimized_model.pkl` | Yes | App starts but RF score = 50.0 (neutral) |
| `models/deep_learning/lstm_model.h5` | No | LSTM disabled, lstm_score = 50.0 |
| `models/deep_learning/tokenizer.pkl` | No (with lstm_model.h5) | LSTM disabled |

---

## 20. Known Limitations & Future Work

### Current limitations

| Issue | Impact | Root cause |
|---|---|---|
| ML model unreliable for unreachable URLs | Risk score may under-estimate | Top 2 features (LineOfCode, NoOfSelfRef) collapse to 0 when page can't be fetched |
| URLSimilarityIndex approximation | Not identical to training pipeline | Training dataset used a different (unknown) similarity algorithm |
| LSTM always returns 50.0 if TensorFlow not installed | LSTM weight contributes neutral score | TensorFlow not in base requirements |
| No persistent cache or history | Restarting server loses all data | In-memory deque + TTLCache |
| History visible to all users | No auth | No authentication layer |
| VirusTotal free tier rate limit | 4 calls/min, 500/day | Free API key |
| WHOIS lookup fails for many TLDs | `age_days: null` | python-whois coverage varies |

### Recommended next steps

1. **Retrain RF model with runtime feature extraction** — current training used pre-fetched
   features; runtime extraction has slightly different distributions. Retrain on URLs
   where features are computed the same way as at inference time.
2. **Redis cache + PostgreSQL history** — replace in-memory structures for persistence
   across restarts and multi-worker deployments.
3. **Install TensorFlow** — LSTM adds meaningful signal for URLs the RF is uncertain about.
4. **Add a URL submission queue** — for slow WHOIS/VT, return a job ID immediately and
   poll for results (WebSocket or SSE).
5. **Rate limiting** — add `flask-limiter` to protect the API.
6. **Authentication** — API key or JWT if exposing publicly.
7. **Batch scan endpoint** — `POST /api/predict/batch` accepting an array of URLs.
8. **Screenshot-based detection** — fetch page screenshot and run a visual classifier
   (OCR + logo detection) to catch brand-spoofing that URL features miss.
