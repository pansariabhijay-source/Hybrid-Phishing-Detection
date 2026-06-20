import requests
from config import GOOGLE_SAFE_BROWSING_KEY, EXTERNAL_API_TIMEOUT

_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

_PAYLOAD_TEMPLATE = {
    "client": {"clientId": "phishguard", "clientVersion": "2.0"},
    "threatInfo": {
        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        "platformTypes": ["ANY_PLATFORM"],
        "threatEntryTypes": ["URL"],
        "threatEntries": [],
    },
}


def check_google_safe_browsing(url: str) -> dict:
    payload = dict(_PAYLOAD_TEMPLATE)
    payload["threatInfo"] = dict(payload["threatInfo"])
    payload["threatInfo"]["threatEntries"] = [{"url": url}]

    try:
        resp = requests.post(
            f"{_ENDPOINT}?key={GOOGLE_SAFE_BROWSING_KEY}",
            json=payload,
            timeout=EXTERNAL_API_TIMEOUT,
        )
        result = resp.json()
        if "matches" in result and result["matches"]:
            threat_type = result["matches"][0].get("threatType", "Unknown")
            return {"status": "Malicious", "threat_type": threat_type, "details": result["matches"]}
        return {"status": "Safe", "threat_type": None, "details": None}
    except requests.Timeout:
        return {"status": "Timeout", "threat_type": None, "details": None}
    except Exception as exc:
        return {"status": "Error", "threat_type": None, "details": str(exc)}
