# PhishGuard v2 — Production Architecture

## Executive Audit of v1 (What We're Replacing and Why)

### Critical Failures in v1

| Issue | Root Cause | Impact |
|---|---|---|
| Inverted ML labels | CSV had `label=0` as phishing, code assumed `label=1` as phishing | google.com classified 99.2% phishing |
| Feature drift | Training computed features from CSV pre-scraped content; inference couldn't replicate | ML score always 0% for any URL |
| Synchronous Flask | No async I/O; 4 external APIs × 10s timeout = 40s max scan | Unusable UX |
| Single model | Random Forest on 31 URL-only features after retrain | 0 brand impersonation detection, 0 visual analysis |
| In-memory state | `deque(maxlen=100)` for history, TTL dict for cache | Data lost on restart, no horizontal scaling |
| Hardcoded secrets | API keys in `config.py` committed to git | Security violation |
| No content sandbox | Page fetched inside app process via requests | SSRF, DoS risk |
| No threat intelligence depth | Only VirusTotal + Google Safe Browsing | 0 URLHaus, 0 OpenPhish, 0 AbuseIPDB |
| No LLM reasoning | System cannot explain WHY a URL is phishing | No analyst explainability |
| No visual analysis | Cannot detect fake Microsoft/Google login clones | Entire class of attacks undetected |
| No homoglyph detection | `gοοgle.com` (Cyrillic о) passes all checks | Bypass trivial |
| No redirect chain analysis | `bit.ly → evil.com` scanned as `bit.ly` | URL shortener blind spot |
| No database | No historical trend, no false positive tracking | Cannot improve over time |
| No tests | Zero unit or integration tests | Can't safely modify anything |
| No Docker | Requires manual environment setup | Not deployable |

---

## v2 Architecture Overview

```
                         ┌─────────────────────────────────────┐
                         │          API Gateway (nginx)         │
                         │   Rate limiting · TLS · CORS · Auth  │
                         └──────────────┬──────────────────────┘
                                        │
                         ┌──────────────▼──────────────────────┐
                         │       FastAPI (Async Python)         │
                         │  POST /api/v1/scan                   │
                         │  GET  /api/v1/history                │
                         │  GET  /api/v1/analysis/{id}          │
                         │  GET  /api/v1/health                 │
                         └──────────────┬──────────────────────┘
                                        │
              ┌─────────────────────────▼─────────────────────────────┐
              │                  Pipeline Orchestrator                  │
              │   Runs all 5 stages concurrently where safe to do so  │
              └──┬─────────┬─────────┬──────────┬────────────────┬───┘
                 │         │         │           │                │
         Stage 1 │ Stage 2 │ Stage 3 │  Stage 4  │    Stage 5    │
                 │         │         │           │                │
    ┌────────────▼─┐  ┌────▼────┐  ┌▼────────┐  ┌▼──────────┐  ┌▼──────────┐
    │ URL Intel    │  │ Content │  │ Visual  │  │  LLM      │  │ ML        │
    │              │  │ Extract │  │ Analysis│  │  Analysis │  │ Ensemble  │
    │ · DNS/WHOIS  │  │         │  │         │  │           │  │           │
    │ · SSL cert   │  │ · Forms │  │ · OCR   │  │ · Claude  │  │ LightGBM  │
    │ · ASN/BGP    │  │ · Inputs│  │ · Logos │  │   Opus /  │  │ XGBoost   │
    │ · VirusTotal │  │ · iFrame│  │ · Layout│  │   claude-sonnet-4-6│  │ CatBoost  │
    │ · GSB        │  │ · JS    │  │ · Brand │  │           │  │ + SHAP    │
    │ · OpenPhish  │  │ · Brand │  │   Match │  │ Reasoning │  │           │
    │ · URLHaus    │  │ · Redirs│  │         │  │ Attack    │  │ 115-dim   │
    │ · AbuseIPDB  │  │ · Cloaks│  │         │  │   Type    │  │ feature   │
    │ · Typosquat  │  │         │  │         │  │           │  │ vector    │
    │ · Homoglyph  │  │         │  │         │  │           │  │           │
    └──────────────┘  └─────────┘  └─────────┘  └───────────┘  └───────────┘
                                        │
                         ┌──────────────▼──────────────────────┐
                         │           Score Aggregator           │
                         │  Bayesian fusion of all 5 stages    │
                         │  Hard overrides for known-bad signals│
                         │  Confidence interval computation     │
                         └──────────────┬──────────────────────┘
                                        │
              ┌─────────────────────────▼─────────────────────────────┐
              │                  Persistence Layer                      │
              │  PostgreSQL (scans + features + audit log)             │
              │  Redis (TTL cache, rate limiting, deduplication)       │
              └───────────────────────────────────────────────────────┘
```

---

## Stage 1 — URL Intelligence

### What it does
Everything derivable from the URL string + DNS/WHOIS + threat lists — no page fetch.

### Signal Sources
| Signal | Method | Timeout |
|---|---|---|
| URL structure | Pure computation | 0ms |
| DNS (A/MX/NS/TXT) | `aiodns` async | 2s |
| WHOIS / domain age | `whois` + cache | 5s |
| SSL certificate | `ssl.get_server_certificate()` | 3s |
| VirusTotal v3 | REST API | 8s |
| Google Safe Browsing v4 | REST API | 5s |
| OpenPhish | Local + hourly refresh | 0ms |
| URLHaus | REST API | 5s |
| AbuseIPDB | REST API | 5s |
| Redirect chain | `httpx` async follow | 8s |

### Key Detections
- **Typosquatting**: Levenshtein + Damerau distance to top-500 brands. Distance ≤ 2 = flagged.
- **Homoglyph attacks**: Unicode confusable character mapping. `gοοgle.com` (Cyrillic) detected.
- **URL shortener expansion**: Detects bit.ly, t.co, tinyurl.com → follows to final destination.
- **Entropy analysis**: High entropy subdomain = DGA or hex-encoded payload.
- **Brand-in-wrong-position**: `paypal.evil.com` = brand in subdomain (not domain).

---

## Stage 2 — Content Intelligence

### What it does
Fetches the page safely inside a timeout-isolated subprocess, extracts all phishing-relevant HTML signals.

### Safety measures
- Fetch runs in a separate process with resource limits
- User agent rotated per request
- Maximum response size: 5MB
- No JavaScript execution at this stage (just HTML parsing)
- Redirect chain recorded (max 10 hops)

### Extracted signals
- All `<form>` elements: action URLs, external submission, hidden fields
- All `<input>` elements: type=password, type=email, autocomplete=cc-number
- `<iframe>` elements: sandbox attribute presence, cross-origin
- `<script>` sources: external, eval(), document.write(), obfuscated patterns
- Brand keywords in title/h1/meta description
- Copyright year validation
- Legitimate trust signals: privacy policy, ToS, social proof
- Cloaking detection: User-agent switching response comparison

---

## Stage 3 — Visual Intelligence

### What it does
Uses Playwright (Chromium headless) to render the page exactly as a user sees it.

### Pipeline
1. Navigate URL in sandboxed Playwright context
2. Wait for network idle (max 10s)
3. Capture full-page screenshot (WebP, max 1920×1080)
4. Run EasyOCR to extract all text
5. Run brand logo detection (CLIP embeddings vs brand logo library)
6. Detect phishing template signatures (known layout fingerprints)
7. Detect fake security indicators (fake SSL padlock, "Secure" text overlays)

### Known phishing template library
Pre-built fingerprints for:
- Microsoft 365 login clone
- Google Workspace login clone
- Apple ID clone
- Chase/WellsFargo/BoA banking clone
- PayPal clone
- Coinbase/MetaMask crypto wallet clone
- DocuSign clone
- DHL/FedEx/UPS shipping notification clone

---

## Stage 4 — LLM Security Analysis

### What it does
Sends a curated security-analyst prompt to Claude (or GPT-5/Gemini 2.5 Pro) with all gathered context.

### Input to LLM
```json
{
  "url": "original URL",
  "final_url": "after redirects",
  "page_title": "extracted title",
  "html_snippet": "first 8KB of HTML",
  "ocr_text": "screenshot OCR output",
  "forms_detected": [...],
  "brand_indicators": [...],
  "dns_info": {...},
  "ssl_info": {...},
  "threat_intel_hits": [...]
}
```

### Output from LLM
```json
{
  "phishing_probability": 0.97,
  "attack_type": "brand_impersonation",
  "targeted_brand": "Microsoft",
  "attack_vector": "Fake Microsoft 365 login capturing O365 credentials",
  "confidence": "high",
  "key_indicators": [
    "Domain registered 3 days ago",
    "Microsoft logo present but domain is microsofft.com",
    "Password field submits to external server",
    "No SSL issued by Microsoft-trusted CA"
  ],
  "reasoning": "Full analyst chain-of-thought..."
}
```

### Model selection
Primary: `claude-opus-4-8` (highest reasoning capability)
Fallback: `claude-sonnet-4-6` (faster, still strong)
External fallback: `gpt-4o` via OpenAI API

---

## Stage 5 — ML Ensemble

### Architecture
```
                    ┌──────────────┐
                    │  115-feature │
                    │  vector      │
                    └──────┬───────┘
                    ┌──────┴──────────────────────┐
                    │                             │
             ┌──────▼──────┐               ┌─────▼──────┐
             │  LightGBM   │               │  CatBoost  │
             │  (primary)  │               │            │
             └──────┬──────┘               └─────┬──────┘
                    │                             │
             ┌──────▼──────┐               ┌─────▼──────┐
             │   XGBoost   │               │  Isotonic  │
             │             │               │ Calibration│
             └──────┬──────┘               └─────┬──────┘
                    └──────────┬──────────────────┘
                         ┌─────▼──────┐
                         │  Stacking  │
                         │  Meta-LR   │
                         └─────┬──────┘
                         ┌─────▼──────┐
                         │   SHAP     │
                         │Explainer   │
                         └────────────┘
```

### Training Strategy
- Dataset: 500K+ URLs (OpenPhish + PhishTank + URLHaus + Tranco Top-1M + Common Crawl)
- Class balance: 50/50 phishing/legitimate with undersampling of majority
- Cross-validation: Stratified 5-fold
- Hyperparameter optimization: Optuna with 100 trials
- Calibration: Isotonic regression (better than Platt for tree-based models)
- Evaluation: ROC-AUC, PR-AUC, F1@0.5, TPR@1%FPR (industry standard)

### 115 Feature Categories
- **URL structure** (35): length, entropy, ratios, special chars, encoding
- **Domain intelligence** (25): age, DNS records, ASN, TLD reputation
- **Content signals** (25): forms, scripts, brand indicators, trust signals
- **Visual signals** (10): brand match, layout template, fake indicators
- **Threat intelligence** (15): API hits, list memberships, reputation scores
- **LLM signals** (5): probability, confidence, attack type encoding

---

## Score Aggregation

### Bayesian fusion
```python
final_score = sum(stage_score[i] * weight[i] for i in available_stages)
            / sum(weight[i] for i in available_stages)
```

### Base weights
| Stage | Weight | Notes |
|---|---|---|
| URL Intelligence | 0.20 | Always available |
| Content | 0.15 | If page reachable |
| Visual | 0.20 | If Playwright installed |
| LLM | 0.25 | Highest signal quality |
| ML Ensemble | 0.20 | Trained model |

### Hard overrides (non-negotiable)
| Condition | Action |
|---|---|
| Google Safe Browsing = MALWARE/PHISHING | score ≥ 90 |
| VirusTotal ≥ 10 malicious engines | score ≥ 85 |
| OpenPhish direct match | score ≥ 95 |
| URLHaus active malware URL | score ≥ 90 |
| Domain age < 3 days + login form | score ≥ 70 |
| Homoglyph detected + brand targeted | score ≥ 75 |

### Verdict thresholds
| Score | Verdict | Color |
|---|---|---|
| 0–19 | SAFE | Green |
| 20–39 | LOW_RISK | Teal |
| 40–59 | SUSPICIOUS | Yellow |
| 60–79 | LIKELY_PHISHING | Orange |
| 80–100 | PHISHING | Red |

---

## Database Schema

### `scans` table
```sql
CREATE TABLE scans (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    url         TEXT NOT NULL,
    url_hash    CHAR(64) NOT NULL,           -- SHA-256, for dedup
    final_url   TEXT,                         -- after redirect chain
    verdict     VARCHAR(20) NOT NULL,
    risk_score  FLOAT NOT NULL,
    confidence  FLOAT NOT NULL,
    
    -- Stage scores
    url_intel_score   FLOAT,
    content_score     FLOAT,
    visual_score      FLOAT,
    llm_score         FLOAT,
    ensemble_score    FLOAT,
    
    -- LLM analysis
    attack_type       VARCHAR(50),
    targeted_brand    VARCHAR(100),
    llm_reasoning     TEXT,
    
    -- Stage outputs (full detail)
    stage_results     JSONB NOT NULL DEFAULT '{}',
    feature_vector    JSONB,
    shap_values       JSONB,
    
    -- Operational
    scan_duration_ms  INTEGER,
    stages_completed  TEXT[],
    cached            BOOLEAN DEFAULT FALSE,
    ip_hash           CHAR(64),              -- rate limiting
    
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Indexes
    CONSTRAINT valid_verdict CHECK (verdict IN (
        'SAFE','LOW_RISK','SUSPICIOUS','LIKELY_PHISHING','PHISHING'
    ))
);

CREATE INDEX idx_scans_url_hash ON scans(url_hash);
CREATE INDEX idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX idx_scans_verdict ON scans(verdict);
CREATE INDEX idx_scans_attack_type ON scans(attack_type) WHERE attack_type IS NOT NULL;
```

### `scan_cache` (Redis key schema)
```
phishguard:scan:{url_sha256}          → full scan result (TTL 300s)
phishguard:vt:{url_sha256}            → VirusTotal result (TTL 3600s)
phishguard:gsb:{url_sha256}           → GSB result (TTL 600s)
phishguard:dns:{domain}               → DNS records (TTL 600s)
phishguard:whois:{domain}             → WHOIS data (TTL 86400s)
phishguard:ssl:{domain}               → SSL cert info (TTL 3600s)
phishguard:ratelimit:{ip_hash}        → request counter (TTL 60s)
```

---

## API Design

### POST /api/v1/scan
```json
// Request
{
  "url": "string (required)",
  "mode": "fast | full | deep",   // fast=stages 1+5, full=all stages, deep=full+LLM
  "options": {
    "follow_redirects": true,
    "max_redirects": 10,
    "timeout_ms": 30000
  }
}

// Response
{
  "scan_id": "uuid",
  "url": "normalized URL",
  "final_url": "after redirects",
  "verdict": "PHISHING",
  "risk_score": 94.7,
  "confidence": 0.96,
  "attack_type": "brand_impersonation",
  "targeted_brand": "Microsoft",
  
  "stages": {
    "url_intel": { "score": 72.0, "signals": [...] },
    "content":   { "score": 88.0, "signals": [...] },
    "visual":    { "score": 95.0, "template_match": "microsoft_365_clone" },
    "llm":       { "score": 97.0, "reasoning": "...", "key_indicators": [...] },
    "ensemble":  { "score": 91.0, "shap_top_features": [...] }
  },
  
  "threat_intel": {
    "virustotal":         { "malicious": 12, "suspicious": 3 },
    "google_safe_browsing": { "threat_type": "SOCIAL_ENGINEERING" },
    "openphish":          { "listed": true },
    "urlhaus":            { "listed": false },
    "abuseipdb":          { "score": 87 }
  },
  
  "domain_info": {
    "age_days": 2,
    "registrar": "NameCheap",
    "country": "US",
    "tld_phishing_rate": 0.34,
    "ssl_issuer": "Let's Encrypt",
    "ssl_days_valid": 1
  },
  
  "screenshot_url": "/api/v1/analysis/{scan_id}/screenshot",
  "iocs": ["evil.com", "198.51.100.42"],
  
  "scan_duration_ms": 4821,
  "cached": false,
  "scan_id": "3f7a...",
  "timestamp": "2026-06-20T13:00:00Z"
}
```

### GET /api/v1/analysis/{scan_id}
Full scan detail including screenshot, SHAP values, full LLM reasoning.

### GET /api/v1/history?limit=50&verdict=PHISHING
Paginated scan history with filtering.

### GET /api/v1/stats
Aggregate stats: total scans, verdict distribution, top attack types, detection rate trends.

### GET /health
Liveness + readiness (model loaded, DB connected, Redis connected).

---

## Frontend Architecture

### Tech Stack
- **Framework**: Next.js 14 (App Router)
- **Language**: TypeScript (strict)
- **Styling**: Tailwind CSS + shadcn/ui
- **State**: Zustand (client) + React Query (server)
- **Charts**: Recharts (not Chart.js — better TypeScript support)
- **WebSocket**: For real-time stage progress updates

### Key Views
1. **Scanner** — URL input, real-time pipeline progress, full result
2. **Dashboard** — Stats charts, recent scans table, threat timeline
3. **Analysis Detail** — Full scan breakdown, screenshot, SHAP waterfall, LLM reasoning
4. **IOC Panel** — Extracted indicators of compromise
5. **Analyst Mode** — Toggle for security researchers (raw features, model confidence intervals)

---

## Infrastructure

### Docker Compose Services
```yaml
services:
  backend:     FastAPI on :8000
  frontend:    Next.js on :3000
  nginx:       Reverse proxy on :80/:443
  postgres:    PostgreSQL 16 on :5432
  redis:       Redis 7 on :6379
  playwright:  Playwright service on :8001 (optional)
```

### CI/CD (GitHub Actions)
- `ci.yml`: lint + typecheck + unit tests + integration tests on every PR
- `security.yml`: SAST (bandit), dependency audit (pip-audit/npm audit), secret scanning
- `deploy.yml`: Build images → push to registry → rolling deploy

---

## Detection Capability Matrix

| Attack Type | v1 | v2 |
|---|---|---|
| Classic phishing URL | Partial | Full |
| Brand impersonation | No | Yes (visual + LLM) |
| Typosquatting | Basic | Advanced (Damerau-Levenshtein) |
| Homoglyph attack | No | Yes (Unicode confusables) |
| URL shortener | No | Yes (redirect chain) |
| Newly registered domain | No | Yes (WHOIS age) |
| Credential harvesting form | No | Yes (content analysis) |
| Visual fake login page | No | Yes (Playwright + template matching) |
| OAuth phishing | No | Yes (LLM reasoning) |
| AI-generated phishing | No | Yes (LLM analysis) |
| Redirect chain cloaking | No | Yes (chain traversal) |
| Cloaked infrastructure | No | Yes (UA switching detection) |
| Banking scam | No | Yes (content + visual) |
| Crypto wallet phishing | No | Yes (keyword + visual) |
| QR code phishing target | No | Yes (analyzes target URL) |
| Parking page detection | No | Yes (content signals) |
