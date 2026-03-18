# 🛡️ PhishGuard AI

<div align="center">

### Hybrid Phishing URL Detection System

*Combining Machine Learning, Deep Learning & Real-Time Threat Intelligence*

![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1-000000?style=for-the-badge&logo=flask&logoColor=white)
![TensorFlow](https://img.shields.io/badge/TensorFlow-2.21-FF6F00?style=for-the-badge&logo=tensorflow&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.8-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge)

</div>

---

## 📌 Overview

**PhishGuard AI** is an intelligent, real-time phishing URL detection system built using a hybrid ensemble framework. It goes beyond simple rule-based detection by combining:

- 🤖 A **Random Forest classifier** trained on BPSO-optimized features
- 🧠 An **LSTM deep learning model** for character-level URL sequence analysis
- 🌐 **Live threat intelligence** from VirusTotal and Google Safe Browsing
- 🔐 **SSL certificate validation** and **WHOIS domain age lookup**

All signals are fused through a **weighted scoring engine** to produce a final risk score, classifying any URL as **Secure**, **Suspicious**, or **Phishing**.

---

## 🎯 Key Features

- ✅ Real-time URL scanning via a clean web interface
- ✅ BPSO-optimized feature selection (26 features from 100+)
- ✅ Hybrid ML + LSTM ensemble scoring
- ✅ Live VirusTotal & Google Safe Browsing API integration
- ✅ SSL certificate and domain age checks
- ✅ Visual threat meter with risk score gauge
- ✅ Feature importance breakdown per scan
- ✅ REST API for programmatic access

---

## 🧠 System Architecture

```
┌─────────────────────────────────────────────────────────┐
│                      Input URL                          │
└───────────────────────┬─────────────────────────────────┘
                        │
          ┌─────────────▼──────────────┐
          │     Feature Extraction      │
          │  (26 BPSO-selected features)│
          └─────────────┬──────────────┘
                        │
        ┌───────────────┼───────────────┐
        │               │               │
   ┌────▼────┐    ┌─────▼─────┐  ┌─────▼──────────────┐
   │ Random  │    │   LSTM    │  │ Threat Intelligence │
   │ Forest  │    │  Model    │  │ Google Safe Browse  │
   │  (ML)   │    │  (DL)     │  │ VirusTotal          │
   │         │    │           │  │ SSL Check           │
   │ 60% wt. │    │ 10% wt.   │  │ WHOIS Lookup        │
   └────┬────┘    └─────┬─────┘  └─────┬──────────────-┘
        │               │               │ 30% wt.
        └───────────────┼───────────────┘
                        │
          ┌─────────────▼──────────────┐
          │    Hybrid Scoring Engine    │
          │  Risk = 0.6×ML + 0.3×Ext   │
          │        + 0.1×LSTM          │
          └─────────────┬──────────────┘
                        │
        ┌───────────────┼───────────────┐
        │               │               │
   ┌────▼────┐    ┌──────▼────┐   ┌─────▼────┐
   │ 🟢 SAFE │    │🟡SUSPICIOUS│   │🔴PHISHING│
   │  0–39   │    │  40–69    │   │  70–100  │
   └─────────┘    └───────────┘   └──────────┘
```

---

## ⚖️ Risk Scoring Formula

```
Final Risk Score = (0.6 × ML Score) + (0.3 × External Score) + (0.1 × LSTM Score)
```

### External Score Breakdown

| Signal | Condition | Score Added |
|--------|-----------|-------------|
| Google Safe Browsing | Malicious match found | +100 |
| VirusTotal | Malicious engines > 0 | +80 |
| VirusTotal | Suspicious engines > 0 | +40 |

### Classification Thresholds

| Label | Score Range | Meaning |
|-------|-------------|---------|
| 🟢 **Secure** | 0 – 39 | URL appears safe to visit |
| 🟡 **Suspicious** | 40 – 69 | Proceed with caution |
| 🔴 **Phishing** | 70 – 100 | Dangerous — do not visit |

---

## 🧬 BPSO Feature Selection

Traditional phishing datasets contain 100+ features. **Binary Particle Swarm Optimization (BPSO)** was used to automatically identify the most discriminative 26 features, improving model accuracy while reducing computation time.

### BPSO Configuration
| Parameter | Value |
|-----------|-------|
| Particles | 10 |
| Iterations | 10 |
| Encoding | Binary (1 = selected, 0 = excluded) |
| Fitness Function | Random Forest Accuracy |

### Selected Features

| # | Feature | Category |
|---|---------|----------|
| 1 | URLSimilarityIndex | URL Structure |
| 2 | CharContinuationRate | URL Structure |
| 3 | URLCharProb | URL Structure |
| 4 | NoOfSubDomain | URL Structure |
| 5 | ObfuscationRatio | URL Structure |
| 6 | NoOfLettersInURL | URL Structure |
| 7 | DegitRatioInURL | URL Structure |
| 8 | NoOfAmpersandInURL | URL Structure |
| 9 | IsHTTPS | Security |
| 10 | LineOfCode | Page Content |
| 11 | LargestLineLength | Page Content |
| 12 | HasTitle | Page Content |
| 13 | DomainTitleMatchScore | Page Content |
| 14 | Robots | Page Content |
| 15 | IsResponsive | Page Content |
| 16 | NoOfURLRedirect | Behavior |
| 17 | NoOfSelfRedirect | Behavior |
| 18 | NoOfiFrame | Behavior |
| 19 | HasExternalFormSubmit | Behavior |
| 20 | Bank | Domain Intelligence |
| 21 | Crypto | Domain Intelligence |
| 22 | HasCopyrightInfo | Page Content |
| 23 | NoOfCSS | Page Content |
| 24 | NoOfJS | Page Content |
| 25 | NoOfSelfRef | Page Content |
| 26 | NoOfEmptyRef | Page Content |

---

## 📁 Project Structure

```
Hybrid-Phishing-Detection/
│
├── 📄 app.py                          # Flask backend + REST API
├── 📄 train_optimized_model.py        # Train Random Forest model
├── 📄 bpso_feature_selection.py       # BPSO feature selection script
├── 📄 optimized_model.pkl             # Saved trained RF model
├── 📄 requirements.txt                # Python dependencies
│
├── 📂 data/
│   └── phishing_dataset.csv           # Labelled phishing dataset
│
├── 📂 models/
│   ├── ensemble.py                    # Ensemble model logic
│   ├── train_models.py                # Model training pipeline
│   └── deep_learning/
│       ├── lstm_predict.py            # LSTM inference module
│       ├── lstm_model.h5              # Saved LSTM model
│       ├── tokenizer.pkl              # URL tokenizer
│       └── train_lstm.py              # LSTM training script
│
├── 📂 utils/
│   ├── feature_extraction.py          # URL feature extractor
│   ├── threat_intel.py                # Threat intelligence check
│   ├── ssl_check.py                   # SSL certificate validator
│   ├── whois_lookup.py                # Domain age via WHOIS
│   ├── virustotal_check.py            # VirusTotal API wrapper
│   ├── google_safe_browsing.py        # Google Safe Browsing wrapper
│   └── adversarial_generator.py       # Adversarial URL generator
│
├── 📂 static/
│   ├── css/style.css                  # Frontend styles
│   └── js/main.js                     # Frontend JavaScript
│
└── 📂 templates/
    ├── base.html                      # Base HTML template
    ├── home.html                      # Landing page
    └── scanner.html                   # URL scanner page
```

---

## ⚙️ Installation & Setup

### Prerequisites
- Python **3.11** (required — TensorFlow doesn't support 3.12+)
- A **VirusTotal** API key — [Get one free](https://www.virustotal.com)
- A **Google Safe Browsing** API key — [Get one free](https://developers.google.com/safe-browsing)

---

### Step 1 — Clone the repository

```bash
git clone https://github.com/pansariabhijay-source/Hybrid-Phishing-Detection.git
cd Hybrid-Phishing-Detection
```

### Step 2 — Install dependencies

```bash
py -3.11 -m pip install -r requirements.txt
```

> ⚠️ Make sure you use `py -3.11` and not just `python` or `pip` — the project requires Python 3.11 specifically for TensorFlow compatibility.

### Step 3 — Configure API keys

Open `config.py` and add your keys:

```python
VIRUSTOTAL_API_KEY = "your_virustotal_key_here"
GOOGLE_SAFE_BROWSING_API_KEY = "your_google_key_here"
```

### Step 4 — Run the application

```bash
py -3.11 app.py
```

### Step 5 — Open in your browser

```
http://127.0.0.1:5000
```

---

## 📡 API Reference

### Health Check
```
GET /api/predict
```
Returns a confirmation that the API is running.

---

### Scan a URL
```
POST /api/predict
Content-Type: application/json
```

**Request Body:**
```json
{
  "url": "https://example.com"
}
```

**Response:**
```json
{
  "prediction": "Phishing",
  "risk_score": 87.5,
  "hybrid_score": 87.5,
  "ml_score": 92.0,
  "lstm_score": 78.3,
  "ssl_status": "Valid SSL Certificate",
  "domain_age": "45 days",
  "virustotal": {
    "malicious": 5,
    "suspicious": 2
  },
  "google_safe_browsing": {
    "status": "Malicious",
    "details": [...]
  },
  "threat_intelligence": {},
  "feature_importance": {
    "URLSimilarityIndex": 0.142,
    "IsHTTPS": 0.098,
    "...": "..."
  },
  "bpso_features": ["URLSimilarityIndex", "CharContinuationRate", "..."]
}
```

---

## 🛠️ Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| Backend | Python 3.11 + Flask | REST API & web server |
| ML Model | scikit-learn (Random Forest) | Primary URL classifier |
| Deep Learning | TensorFlow 2.21 + Keras (LSTM) | Sequence-based analysis |
| Optimization | BPSO via NumPy | Feature selection |
| Threat Intel | VirusTotal API | Multi-engine AV scanning |
| Threat Intel | Google Safe Browsing API | Known phishing/malware DB |
| Domain Info | python-whois + tldextract | Domain age & TLD parsing |
| SSL | pyOpenSSL | Certificate validation |
| Frontend | HTML + CSS + JavaScript | Scanner UI |

---

## 🖥️ Screenshots

> Add screenshots of your running app here for extra impact!
> `Home Page → Scanner Page → Result with Risk Gauge`

---

## ⚠️ Disclaimer

This project is developed for **academic and research purposes only**. The authors are not responsible for any misuse. Do not rely solely on this tool for security decisions in production environments.

---

## 📄 License

This project is licensed under the **MIT License** — feel free to use, modify, and distribute with attribution.

---

<div align="center">

Made with ❤️ for cybersecurity research

⭐ Star this repo if you found it useful!

</div>
