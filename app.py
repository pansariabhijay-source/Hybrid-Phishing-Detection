import os
import time
import logging
import hashlib
from concurrent.futures import ThreadPoolExecutor
from collections import deque
from datetime import datetime, timezone

import joblib
import warnings
from flask import Flask, render_template, request, jsonify
from flask_cors import CORS

warnings.filterwarnings("ignore")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("phishguard")

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------
app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}})

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
from config import (
    SELECTED_FEATURES,
    WEIGHT_ML, WEIGHT_EXTERNAL, WEIGHT_LSTM,
    THRESHOLD_PHISHING, THRESHOLD_SUSPICIOUS,
    MAX_HISTORY_ENTRIES,
    EXTERNAL_API_TIMEOUT,
)

# ---------------------------------------------------------------------------
# Load models once at startup
# ---------------------------------------------------------------------------
_BASE = os.path.dirname(os.path.abspath(__file__))

try:
    _saved = joblib.load(os.path.join(_BASE, "optimized_model.pkl"))
    if isinstance(_saved, dict):
        _rf_model = _saved["model"]
        SELECTED_FEATURES = _saved["features"]   # overrides config import
    else:
        _rf_model = _saved                        # legacy plain classifier
    logger.info(f"RF model loaded ({len(SELECTED_FEATURES)} features).")
except Exception as exc:
    logger.error(f"RF model load failed: {exc}")
    _rf_model = None

try:
    from models.deep_learning.lstm_predict import predict_lstm as _predict_lstm_raw
    _lstm_available = True
    logger.info("LSTM model loaded.")
except Exception as exc:
    logger.warning(f"LSTM model unavailable: {exc}")
    _lstm_available = False

# ---------------------------------------------------------------------------
# In-memory cache + history
# ---------------------------------------------------------------------------
from utils.cache import cache, make_key

_history: deque = deque(maxlen=MAX_HISTORY_ENTRIES)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _classify(score: float) -> str:
    if score >= THRESHOLD_PHISHING:
        return "Phishing"
    if score >= THRESHOLD_SUSPICIOUS:
        return "Suspicious"
    return "Secure"


def _normalise_url(raw: str) -> str:
    raw = raw.strip()
    if raw and not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return raw


def _ml_score(features_dict: dict) -> float:
    if not _rf_model:
        return 50.0
    vec = [features_dict.get(f, 0) for f in SELECTED_FEATURES]
    prob = _rf_model.predict_proba([vec])[0][1]
    return round(prob * 100, 2)


def _lstm_score(url: str) -> float:
    if not _lstm_available:
        return 50.0
    try:
        return round(float(_predict_lstm_raw(url)), 2)
    except Exception as exc:
        logger.warning(f"LSTM failed for {url}: {exc}")
        return 50.0


def _feature_importance() -> dict:
    if not _rf_model:
        return {}
    try:
        # CalibratedClassifierCV wraps the base estimator — dig into it
        base = _rf_model.calibrated_classifiers_[0].estimator
        imp  = base.feature_importances_
    except Exception:
        try:
            imp = _rf_model.feature_importances_
        except Exception:
            return {}
    return {f: round(float(v), 4) for f, v in zip(SELECTED_FEATURES, imp)}


# ---------------------------------------------------------------------------
# Routes — Pages
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("home.html")


@app.route("/scanner")
def scanner():
    return render_template("scanner.html")


# ---------------------------------------------------------------------------
# Route — API: predict
# ---------------------------------------------------------------------------

@app.route("/api/predict", methods=["POST"])
def api_predict():
    t0 = time.perf_counter()

    body = request.get_json(silent=True) or {}
    raw_url = body.get("url", "")

    if not raw_url:
        return jsonify({"error": "URL is required"}), 400
    if len(raw_url) > 2048:
        return jsonify({"error": "URL exceeds 2048 characters"}), 400

    url = _normalise_url(raw_url)

    # ---- Cache check ----
    ck = make_key("predict", url)
    cached = cache.get(ck)
    if cached:
        cached["cached"] = True
        return jsonify(cached)

    try:
        # ---- Feature extraction (fetches page content) ----
        from utils.feature_extraction import extract_features
        features = extract_features(url)

        # ---- ML + LSTM (fast, CPU-bound) ----
        ml = _ml_score(features)
        lstm = _lstm_score(url)

        # ---- External checks in parallel ----
        from utils.virustotal_check import check_virustotal
        from utils.google_safe_browsing import check_google_safe_browsing
        from utils.ssl_check import check_ssl
        from utils.whois_lookup import get_domain_age

        def _vt():
            k = make_key("vt", url)
            v = cache.get(k)
            if v is None:
                v = check_virustotal(url)
                cache.set(k, v)
            return v

        def _gsb():
            k = make_key("gsb", url)
            v = cache.get(k)
            if v is None:
                v = check_google_safe_browsing(url)
                cache.set(k, v)
            return v

        def _ssl():
            k = make_key("ssl", url)
            v = cache.get(k)
            if v is None:
                v = check_ssl(url)
                cache.set(k, v)
            return v

        def _whois():
            k = make_key("whois", url)
            v = cache.get(k)
            if v is None:
                v = get_domain_age(url)
                cache.set(k, v)
            return v

        with ThreadPoolExecutor(max_workers=4) as ex:
            fvt   = ex.submit(_vt)
            fgsb  = ex.submit(_gsb)
            fssl  = ex.submit(_ssl)
            fwho  = ex.submit(_whois)

            vt_result = fvt.result(timeout=EXTERNAL_API_TIMEOUT)   or {}
            gsb_result = fgsb.result(timeout=EXTERNAL_API_TIMEOUT) or {"status": "Unknown"}
            ssl_result = fssl.result(timeout=EXTERNAL_API_TIMEOUT) or {"valid": False, "status": "Unknown"}
            whois_result = fwho.result(timeout=20)                 or {}

        # ---- Scoring ----
        gsb_status   = gsb_result.get("status", "Unknown")
        vt_malicious  = int(vt_result.get("malicious", 0))
        vt_suspicious = int(vt_result.get("suspicious", 0))

        external_score = 0.0
        if gsb_status == "Malicious":
            external_score = 100.0
        elif vt_malicious > 0:
            external_score = min(vt_malicious * 15, 95)
        elif vt_suspicious > 0:
            external_score = min(vt_suspicious * 8, 50)

        # The RF model is URL-only: scores are reliable regardless of whether the
        # page is reachable.  Use config weights unconditionally.
        w_ml, w_ext, w_lstm = WEIGHT_ML, WEIGHT_EXTERNAL, WEIGHT_LSTM

        # Small baseline for HTTP + bad/missing SSL — a real signal even with no
        # external API hits.
        ssl_bad = not (ssl_result.get("valid", True))
        baseline = 5 if (not features.get("IsHTTPS") and ssl_bad) else 0

        risk = round(
            min(max(
                w_ml * ml + w_ext * external_score + w_lstm * lstm + baseline,
                0), 100),
            2,
        )

        # Hard overrides: authoritative external signals take precedence
        if gsb_status == "Malicious":
            risk = max(risk, 85.0)
        if vt_malicious >= 5:
            risk = max(risk, 80.0)

        label = _classify(risk)

        # ---- Threat summary ----
        from utils.threat_intel import build_threat_summary
        threat_summary = build_threat_summary(vt_result, gsb_result, ssl_result, whois_result, ml, lstm)

        elapsed_ms = round((time.perf_counter() - t0) * 1000)

        payload = {
            "url": url,
            "prediction": label,
            "risk_score": risk,
            "hybrid_score": risk,
            "ml_score": ml,
            "lstm_score": lstm,
            "feature_importance": _feature_importance(),
            "features": {k: round(float(v), 4) if isinstance(v, float) else v for k, v in features.items()},
            "ssl": ssl_result,
            "ssl_status": ssl_result.get("status", "Unknown"),
            "domain_age": whois_result,
            "virustotal": vt_result,
            "google_safe_browsing": gsb_result,
            "threat_summary": threat_summary,
            "bpso_features": SELECTED_FEATURES,
            "scan_time_ms": elapsed_ms,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "cached": False,
        }

        _history.appendleft({
            "url": url,
            "prediction": label,
            "risk_score": risk,
            "timestamp": payload["timestamp"],
            "scan_time_ms": elapsed_ms,
        })

        cache.set(ck, payload)
        logger.info(f"[{label}] {url} → risk={risk} ml={ml} lstm={lstm} ext={external_score} ({elapsed_ms}ms)")
        return jsonify(payload)

    except Exception as exc:
        logger.exception(f"Error scanning {url}: {exc}")
        return jsonify({"error": str(exc)}), 500


# ---------------------------------------------------------------------------
# Route — API: history
# ---------------------------------------------------------------------------

@app.route("/api/history", methods=["GET"])
def api_history():
    limit = min(int(request.args.get("limit", 20)), MAX_HISTORY_ENTRIES)
    return jsonify(list(_history)[:limit])


# ---------------------------------------------------------------------------
# Route — API: stats
# ---------------------------------------------------------------------------

@app.route("/api/stats", methods=["GET"])
def api_stats():
    h = list(_history)
    total = len(h)
    return jsonify({
        "total_scans": total,
        "phishing":   sum(1 for x in h if x["prediction"] == "Phishing"),
        "suspicious": sum(1 for x in h if x["prediction"] == "Suspicious"),
        "secure":     sum(1 for x in h if x["prediction"] == "Secure"),
        "cache":      cache.stats(),
    })


# ---------------------------------------------------------------------------
# Route — Health check
# ---------------------------------------------------------------------------

@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "rf_model": _rf_model is not None,
        "rf_features": len(SELECTED_FEATURES) if _rf_model else 0,
        "lstm": _lstm_available,
        "cache": cache.stats(),
    })


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.getenv("PORT", 5001))
    app.run(debug=False, host="0.0.0.0", port=port, threaded=True)
