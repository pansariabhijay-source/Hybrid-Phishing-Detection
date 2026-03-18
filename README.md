# PhishGuard AI

A phishing URL detection system built on a hybrid ensemble of machine learning, deep learning, and real-time threat intelligence. It doesn't rely on a single model — it cross-validates every URL across multiple layers before reaching a verdict.

---

## Why I Built This

Most phishing detectors either use a single ML model or just check a blocklist. The problem is that neither approach holds up well on its own. A model trained on static features can be fooled by adversarial URLs, and blocklists are always one step behind.

PhishGuard combines both — a trained classifier, a sequence-aware LSTM, and live API checks — then weighs them together into a single risk score. The idea was to make something that's harder to slip past.

---

## How It Works

Every URL goes through three stages:

**1. Feature Extraction**
Twenty-six features are pulled from the URL and its page — things like subdomain count, obfuscation ratio, redirect chains, iFrame presence, form submission targets, and whether the domain title matches the page title. These features were selected using Binary Particle Swarm Optimization (BPSO) from a much larger pool.

**2. Model Predictions**
- A **Random Forest classifier** scores the URL based on the extracted features
- An **LSTM model** reads the URL character by character and flags suspicious patterns in the sequence itself

**3. External Verification**
- **VirusTotal** — checks the URL against 70+ antivirus engines
- **Google Safe Browsing** — checks against Google's known threat database
- **SSL validation** — verifies certificate authenticity
- **WHOIS lookup** — flags domains that were registered very recently

**Final Score**
```
Risk Score = (0.6 × ML) + (0.3 × External) + (0.1 × LSTM)
```

| Score Range | Verdict |
|-------------|---------|
| 0 – 39 | Secure |
| 40 – 69 | Suspicious |
| 70 – 100 | Phishing |

---

## Stack

- **Backend** — Python 3.11, Flask
- **ML** — scikit-learn (Random Forest)
- **Deep Learning** — TensorFlow 2.21, Keras (LSTM)
- **Feature Selection** — BPSO (NumPy)
- **APIs** — VirusTotal, Google Safe Browsing
- **Other** — pyOpenSSL, python-whois, tldextract, BeautifulSoup

---

## Project Structure

```
├── app.py                        # Flask app and prediction API
├── optimized_model.pkl           # Trained Random Forest model
├── train_optimized_model.py      # Training script
├── bpso_feature_selection.py     # BPSO feature selection
├── requirements.txt
│
├── models/
│   └── deep_learning/
│       ├── lstm_model.h5         # Trained LSTM model
│       ├── lstm_predict.py       # LSTM inference
│       └── tokenizer.pkl
│
├── utils/
│   ├── feature_extraction.py
│   ├── ssl_check.py
│   ├── whois_lookup.py
│   ├── virustotal_check.py
│   ├── google_safe_browsing.py
│   └── threat_intel.py
│
├── templates/
│   ├── base.html
│   ├── home.html
│   └── scanner.html
│
└── static/
    ├── css/style.css
    └── js/main.js
```

---

## Setup

Requires Python 3.11. TensorFlow doesn't support 3.12+ on Windows yet.

```bash
git clone https://github.com/pansariabhijay-source/Hybrid-Phishing-Detection.git
cd Hybrid-Phishing-Detection

py -3.11 -m pip install -r requirements.txt
```

Add your API keys to `config.py`:

```python
VIRUSTOTAL_API_KEY = "your_key"
GOOGLE_SAFE_BROWSING_API_KEY = "your_key"
```

Run:

```bash
py -3.11 app.py
```

Open `http://127.0.0.1:5000`

---

## API

```
POST /api/predict
Content-Type: application/json

{ "url": "https://example.com" }
```

Returns prediction, risk score, ML/LSTM scores, SSL status, domain age, VirusTotal results, and per-feature importance.

---

## BPSO Feature Selection

The full dataset had 100+ features. BPSO was run with 10 particles over 10 iterations, using Random Forest accuracy as the fitness function. It converged on 26 features that gave the best generalisation without overfitting.

Selected features span URL structure, page content, domain behaviour, and security signals — covering both the URL itself and what the page actually does when loaded.

---

## Author

**Abhijay Pansari**  
[github.com/pansariabhijay-source](https://github.com/pansariabhijay-source)

---

## License

MIT
