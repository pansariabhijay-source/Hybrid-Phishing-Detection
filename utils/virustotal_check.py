import base64
import requests
from config import VIRUSTOTAL_API_KEY, EXTERNAL_API_TIMEOUT


def check_virustotal(url: str) -> dict:
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": VIRUSTOTAL_API_KEY},
            timeout=EXTERNAL_API_TIMEOUT,
        )
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
        if resp.status_code == 404:
            return {"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "note": "Not analysed"}
        return {"error": f"HTTP {resp.status_code}"}
    except requests.Timeout:
        return {"error": "Timeout"}
    except Exception as exc:
        return {"error": str(exc)}
