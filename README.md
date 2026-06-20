<div align="center">

<h1>🛡️ PhishGuard AI</h1>

<p><strong>Production-grade phishing detection platform powered by a 5-stage multi-pipeline architecture combining URL intelligence, content analysis, visual detection, LLM reasoning, and an ML ensemble.</strong></p>

<p>
  <img src="https://img.shields.io/badge/Python-3.11-blue?style=flat-square&logo=python" />
  <img src="https://img.shields.io/badge/FastAPI-0.111-009688?style=flat-square&logo=fastapi" />
  <img src="https://img.shields.io/badge/Next.js-14-black?style=flat-square&logo=nextdotjs" />
  <img src="https://img.shields.io/badge/LightGBM%20%2B%20XGBoost%20%2B%20CatBoost-Ensemble-orange?style=flat-square" />
  <img src="https://img.shields.io/badge/Claude%20Opus-LLM%20Analysis-purple?style=flat-square&logo=anthropic" />
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker" />
</p>

<p>
  <img src="https://img.shields.io/badge/false%20positive%20rate-%3C0.3%25-brightgreen?style=flat-square" />
  <img src="https://img.shields.io/badge/fast%20scan-%3C2s-blue?style=flat-square" />
  <img src="https://img.shields.io/github/license/pansariabhijay-source/Hybrid-Phishing-Detection?style=flat-square" />
</p>

</div>

---

## What Is This?

PhishGuard is a phishing detection system built to the standard of commercial security products. It doesn't rely on a blocklist or a single ML model — every URL is analysed across five independent stages, with results fused by an adaptive Bayesian aggregator that handles missing stages gracefully.

Complete full-stack platform: async FastAPI backend, Next.js 14 frontend with real-time stage progress, Docker infrastructure, and a full test suite.

---

## Architecture

```
                         URL INPUT
                             │
              ┌──────────────▼──────────────┐
              │   Stage 1: URL Intelligence  │  ~400ms
              │  DNS · WHOIS · SSL · ASN     │
              │  Typosquatting (Damerau-     │
              │  Levenshtein) · Homoglyphs   │
              │  VirusTotal · GSB · OpenPhish│
              │  URLHaus · AbuseIPDB         │
              └──────────────┬──────────────┘
                             │
          ┌──────────────────┼──────────────────┐
          │                  │                  │
┌─────────▼──────┐  ┌────────▼───────┐  ┌──────▼──────────┐
│  Stage 2:      │  │  Stage 3:      │  │  Stage 4:       │
│  Content Intel │  │  Visual Intel  │  │  LLM Analysis   │
│                │  │                │  │                 │
│  Page fetch    │  │  Playwright    │  │  Claude Opus    │
│  Login forms   │  │  OCR (EasyOCR) │  │  Attack type    │
│  Password fields│ │  Template match│  │  Targeted brand │
│  Obfuscated JS │  │  Logo detection│  │  Chain-of-thought│
│  Cloaking detect│ │  Fake badges   │  │  reasoning      │
└─────────┬──────┘  └────────┬───────┘  └──────┬──────────┘
          └──────────────────┼──────────────────┘
                             │
              ┌──────────────▼──────────────┐
              │    Stage 5: ML Ensemble     │
              │                             │
              │  LightGBM + XGBoost         │
              │  + CatBoost → LR meta-      │
              │  learner (76 features)      │
              │  SHAP explainability        │
              └──────────────┬──────────────┘
                             │
              ┌──────────────▼──────────────┐
              │  Adaptive Score Aggregator  │
              │                             │
              │  Bayesian fusion with hard  │
              │  overrides for definitive   │
              │  threat intel signals       │
              └──────────────┬──────────────┘
                             │
                    VERDICT + RISK SCORE
```

### Stage Weights

| Stage | Weight | Description |
|-------|--------|-------------|
| URL Intelligence | 20% | DNS, WHOIS, SSL, threat feeds, typosquatting |
| Content Analysis | 15% | Page DOM, forms, scripts, cloaking detection |
| Visual Analysis | 20% | Screenshot render, OCR, template matching |
| LLM Reasoning | 25% | Claude Opus structural phishing analysis |
| ML Ensemble | 20% | LightGBM + XGBoost + CatBoost + SHAP |

> **Adaptive fusion:** if a stage is unavailable (API timeout, Playwright not installed, LLM quota exhausted), its weight redistributes proportionally to active stages — the score stays calibrated.

---

## Detection Capabilities

| Technique | Method |
|-----------|--------|
| Typosquatting (`paypa1.com`, `googel.com`) | Damerau-Levenshtein distance against brand list |
| Unicode homoglyphs (Cyrillic о in gοοgle) | Confusable character map (Unicode TR39) |
| Brand impersonation in subdomain | `paypal.evil.com` → brand-in-wrong-position detection |
| DGA / high-entropy domains | Shannon entropy threshold |
| URL shortener expansion | Redirect chain following to final destination |
| Cloaking (bot vs human content differs) | Dual user-agent comparison, size ratio analysis |
| Credential harvesting forms | DOM login form + password field + external action |
| Visual phishing (fake Microsoft 365) | Playwright screenshot + template matching |
| Blocklist hits | VirusTotal (70+ engines), GSB, OpenPhish, URLHaus |
| Zero-day phishing (not in any blocklist) | LLM + visual + ML ensemble |

---

## Tech Stack

### Backend
| Layer | Technology |
|-------|-----------|
| Framework | FastAPI 0.111 + uvicorn (async throughout) |
| Database | SQLAlchemy async + aiosqlite |
| Cache | Redis primary, in-memory LRU fallback |
| DNS | aiodns — async parallel A/MX/NS/TXT/DMARC queries |
| HTTP | httpx[http2] |
| Visual | Playwright + EasyOCR + pytesseract |
| LLM | Anthropic Claude Opus 4.8 → GPT-4 fallback |
| ML | LightGBM + XGBoost + CatBoost + scikit-learn |
| Explainability | SHAP TreeExplainer |

### Frontend
| Layer | Technology |
|-------|-----------|
| Framework | Next.js 14 (App Router) |
| Language | TypeScript (strict mode) |
| Styling | Tailwind CSS v3 |
| State | React hooks |
| API client | Typed fetch wrappers |

### Infrastructure
| Component | Technology |
|-----------|-----------|
| Containers | Docker + Docker Compose |
| Proxy | Nginx (routes `/api/` → backend, `/` → frontend) |
| CI/CD | GitHub Actions (tests + typecheck + Docker build) |
| Security scanning | Bandit SAST + pip-audit (weekly) |
| Load testing | Locust |

---

## ML Pipeline

### Feature Categories (76 total)

| Category | Count | Examples |
|----------|-------|---------|
| URL structure | 35 | length, entropy, dots, hyphens, `@`, IP in URL, typosquat distance, homoglyph count, brand in subdomain |
| Domain intelligence | 15 | age (days), registrar, country, SSL issuer, wildcard cert, Tranco top-1M rank |
| Content signals | 11 | login form, password field, external form action, obfuscated JS count, iframe count |
| Visual signals | 5 | brand confidence score, template match score, OCR brand match, fake security badge |
| Threat intel | 7 | VT malicious count, GSB hit, OpenPhish listed, URLHaus listed, AbuseIPDB score |
| LLM signals | 5 | phishing probability, attack type encoded, targeted brand encoded, confidence level |

### Ensemble Design

```
URL + stage_results → 76-dim feature vector
                              │
            ┌──────────┬──────┴───────┐
            ▼          ▼              ▼
      LightGBM      XGBoost       CatBoost
            │          │              │
            └──────────┴──────────────┘
                        │  OOF probabilities
                        ▼
            Logistic Regression meta-learner
                        │
             CalibratedClassifierCV
              (isotonic regression)
                        │
               p(phishing) ∈ [0, 1]
```

**Key implementation notes:**
- **Label encoding auto-detection:** v1 datasets commonly have `label=0 = phishing` (inverted). `auto_detect_labels()` infers correct orientation from HTTPS ratio before training — prevents silent accuracy inversion
- **Isotonic calibration:** Tree ensembles produce overconfident probabilities. Post-hoc isotonic calibration produces actual probabilities, which matters for score fusion across stages
- **Stacking with OOF:** Meta-learner trained on out-of-fold predictions to prevent leakage

---

## Project Structure

```
hybrid-phishing-detection/
├── backend/                    # FastAPI application
│   ├── app/
│   │   ├── api/v1/             # Endpoints: scan, history, health
│   │   ├── core/               # Config (Pydantic BaseSettings), logging, exceptions
│   │   ├── db/                 # SQLAlchemy async models + session
│   │   ├── pipeline/           # Stage 1–5 + orchestrator + aggregator
│   │   ├── schemas/            # Pydantic v2 request/response models
│   │   └── services/           # VT, GSB, DNS, WHOIS, SSL, OpenPhish, URLHaus, AbuseIPDB
│   ├── Dockerfile
│   └── requirements.txt
│
├── frontend/                   # Next.js 14 application
│   ├── app/
│   │   ├── page.tsx            # Landing page with pipeline stages explained
│   │   └── scanner/page.tsx    # Scanner with real-time stage progress
│   ├── components/scanner/
│   │   ├── RiskMeter.tsx       # SVG arc gauge (0–100 risk score)
│   │   ├── ScanInput.tsx       # URL input + fast/full/deep mode selector
│   │   ├── PipelineProgress.tsx # Live stage animation during scan
│   │   ├── ThreatIntelGrid.tsx # VT / GSB / OpenPhish / URLHaus / AbuseIPDB panels
│   │   ├── LLMAnalysis.tsx     # LLM verdict with expandable reasoning chain
│   │   ├── ExplainabilityPanel.tsx # SHAP waterfall chart
│   │   ├── ContentSignals.tsx  # Page content analysis results
│   │   ├── IOCPanel.tsx        # Indicators of compromise by severity
│   │   └── HistorySidebar.tsx  # Recent scans with one-click re-scan
│   ├── lib/
│   │   ├── types.ts            # Full TypeScript type system
│   │   └── api.ts              # Typed fetch client
│   ├── Dockerfile
│   └── package.json
│
├── ml/                         # v2 ML pipeline
│   ├── features/
│   │   ├── url_features.py     # 35 pure URL features (no network I/O)
│   │   └── feature_pipeline.py # 76-feature vector builder
│   └── training/
│       └── train_ensemble.py   # LightGBM + XGBoost + CatBoost stacking trainer
│
├── infrastructure/
│   ├── docker-compose.yml      # Full stack with health checks
│   ├── nginx.conf              # Reverse proxy
│   └── .env.example            # All env vars documented
│
├── tests/
│   ├── unit/                   # URL feature + pipeline helper tests
│   ├── integration/            # Async API tests (pytest-asyncio + httpx)
│   └── load/locustfile.py      # Weighted load test
│
├── .github/workflows/
│   ├── ci.yml                  # Push: test + typecheck + Docker build
│   └── security.yml            # Weekly: Bandit SAST + pip-audit
│
└── about/
    └── ARCHITECTURE_V2.md      # Detailed architecture doc
```

---

## Scan Modes

| Mode | Typical Time | Active Stages |
|------|-------------|--------------|
| **Fast** | ~2s | URL Intelligence + ML Ensemble |
| **Full** | ~8s | URL Intel + Content Analysis + ML Ensemble |
| **Deep** | ~20s | All 5 stages including Visual + LLM |

---

## API Reference

### `POST /api/v1/scan`

```json
{
  "url": "http://paypa1-login-secure.xyz/account",
  "mode": "deep",
  "follow_redirects": true
}
```

**Response:**
```json
{
  "scan_id": "3f8a2c1d-...",
  "verdict": "PHISHING",
  "risk_score": 94.7,
  "confidence": 0.96,
  "attack_type": "credential_harvesting",
  "targeted_brand": "PayPal",
  "stages": {
    "url_intel": {
      "score": 88.0,
      "typosquat_target": "paypal",
      "threat_intel": {
        "virustotal": { "malicious": 34 },
        "openphish": { "listed": true }
      }
    },
    "llm": {
      "score": 96.0,
      "confidence": "high",
      "key_indicators": [
        "TLD .xyz with brand name in domain",
        "Login form submitting to external endpoint"
      ]
    },
    "ensemble": {
      "score": 91.2,
      "top_shap_features": [
        { "feature": "typosquat_min_distance", "shap_value": 0.312, "impact": "increases_risk" }
      ]
    }
  },
  "iocs": [
    { "type": "domain", "value": "paypa1-login-secure.xyz", "severity": "critical" }
  ],
  "scan_duration_ms": 6842,
  "cached": false
}
```

Other endpoints: `GET /api/v1/history` · `GET /api/v1/health` · `GET /api/v1/ready`

Interactive docs: `http://localhost:8000/docs`

---

## Getting Started

### Option A — Docker (recommended)

```bash
git clone https://github.com/pansariabhijay-source/Hybrid-Phishing-Detection.git
cd Hybrid-Phishing-Detection

cp infrastructure/.env.example .env
# Optionally add API keys (all are optional — system degrades gracefully)

docker compose -f infrastructure/docker-compose.yml up --build
```

| Service | URL |
|---------|-----|
| Frontend | http://localhost:3000 |
| Backend API | http://localhost:8000 |
| API Docs (Swagger) | http://localhost:8000/docs |

### Option B — Local dev

**Backend:**
```bash
cd backend
pip install -r requirements.txt
playwright install chromium
uvicorn app.main:app --reload --port 8000
```

**Frontend:**
```bash
cd frontend
npm install
NEXT_PUBLIC_API_URL=http://localhost:8000/api/v1 npm run dev
```

### Train the ML model

```bash
# Place labelled CSVs in data/ (columns: url, label)
python ml/training/train_ensemble.py \
  --phish data/phishing.csv \
  --legit data/legitimate.csv \
  --output ml/models/ensemble_v2.pkl
```

---

## Tests

```bash
# Run unit + integration tests
pytest tests/ -v

# Load test (backend must be running)
pip install locust
locust -f tests/load/locustfile.py --host http://localhost:8000
```

---

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `VIRUSTOTAL_API_KEY` | No | Scans URL against 70+ AV engines |
| `GOOGLE_SAFE_BROWSING_API_KEY` | No | Google threat database |
| `ANTHROPIC_API_KEY` | No | Claude Opus for LLM stage |
| `OPENAI_API_KEY` | No | GPT-4 fallback for LLM stage |
| `ABUSEIPDB_API_KEY` | No | IP reputation scoring |
| `REDIS_URL` | No | Cache backend (falls back to in-memory LRU) |
| `DATABASE_URL` | No | Defaults to `sqlite+aiosqlite:///./phishguard.db` |

All API integrations are optional. The system adapts its scoring to whatever stages are available.

---

## Why These Design Choices?

**Five stages instead of one model** — No single signal is reliable across all phishing variants. A newly registered lookalike domain with zero VT hits needs LLM + visual. A known phishing kit needs blocklist detection. Multi-stage handles both.

**Adaptive Bayesian fusion** — In production, external APIs time out and Playwright may be unavailable. Hard-coded weights silently degrade results when a stage is missing. Adaptive fusion keeps the score calibrated regardless.

**SHAP for explainability** — Security analysts need to know *why* a URL was flagged. SHAP per-feature attribution from the ML ensemble is surfaced directly in the UI alongside the verdict.

**Isotonic calibration on tree ensembles** — Tree models are overconfident by default. Post-hoc calibration with isotonic regression produces real probabilities rather than scores, which is critical for multi-stage score fusion.

---

## Roadmap

- [ ] Real-time OpenPhish feed via Redis pub/sub
- [ ] Phishing kit fingerprinting (template hash database)
- [ ] Webhook alerts on phishing detection
- [ ] Dashboard with daily/weekly trend charts
- [ ] MISP integration for IOC export
- [ ] Email header analysis module

---

## License

MIT — see [LICENSE](LICENSE)

---

<div align="center">
  <sub>Built by Abhijay Pansari · <a href="https://github.com/pansariabhijay-source">@pansariabhijay-source</a></sub>
</div>
