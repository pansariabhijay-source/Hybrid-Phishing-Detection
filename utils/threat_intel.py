"""
Aggregate threat intelligence summary derived from sub-checks.
Previously a placeholder — now builds a structured summary from real check results.
"""


def build_threat_summary(
    vt: dict,
    gsb: dict,
    ssl: dict,
    whois: dict,
    ml_score: float,
    lstm_score: float,
) -> dict:
    threats = []
    risk_factors = []

    # VirusTotal
    vt_mal = vt.get("malicious", 0)
    vt_sus = vt.get("suspicious", 0)
    if vt_mal > 0:
        threats.append(f"Flagged by {vt_mal} VirusTotal engine(s)")
        risk_factors.append("virustotal_malicious")
    elif vt_sus > 0:
        threats.append(f"Marked suspicious by {vt_sus} VirusTotal engine(s)")
        risk_factors.append("virustotal_suspicious")

    # Google Safe Browsing
    gsb_status = gsb.get("status", "Unknown")
    if gsb_status == "Malicious":
        threats.append(f"Google Safe Browsing: {gsb.get('threat_type', 'threat detected')}")
        risk_factors.append("gsb_malicious")

    # SSL
    if ssl and not ssl.get("valid", True):
        threats.append(f"SSL issue: {ssl.get('status', 'Invalid')}")
        risk_factors.append("ssl_invalid")

    # Domain age
    age_days = whois.get("age_days") if whois else None
    if age_days is not None and age_days < 30:
        threats.append(f"Very new domain ({age_days} days old)")
        risk_factors.append("new_domain")
    elif age_days is not None and age_days < 180:
        risk_factors.append("young_domain")

    # ML signals
    if ml_score > 80:
        risk_factors.append("high_ml_score")
    if lstm_score > 80:
        risk_factors.append("high_lstm_score")

    severity = "high" if len([f for f in risk_factors if "malicious" in f or "high" in f]) >= 1 else (
        "medium" if risk_factors else "low"
    )

    return {
        "threats_found": threats,
        "risk_factors": risk_factors,
        "severity": severity,
        "total_signals": len(risk_factors),
    }
