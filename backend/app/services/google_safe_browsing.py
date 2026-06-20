"""Google Safe Browsing v4 API service."""
from __future__ import annotations

import httpx

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import GoogleSafeBrowsingResult
from .cache import cache, make_key

logger = get_logger(__name__)
settings = get_settings()

_GSB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

_THREAT_TYPES = [
    "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]
_PLATFORM_TYPES = ["ANY_PLATFORM"]
_ENTRY_TYPES = ["URL"]


async def check(url: str) -> GoogleSafeBrowsingResult | None:
    if not settings.gsb_available:
        return None

    cache_key = make_key("gsb", url)
    cached = await cache.get(cache_key)
    if cached:
        return GoogleSafeBrowsingResult(**cached)

    payload = {
        "client": {"clientId": "phishguard", "clientVersion": "2.0"},
        "threatInfo": {
            "threatTypes": _THREAT_TYPES,
            "platformTypes": _PLATFORM_TYPES,
            "threatEntryTypes": _ENTRY_TYPES,
            "threatEntries": [{"url": url}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=settings.GSB_TIMEOUT) as client:
            resp = await client.post(
                f"{_GSB_URL}?key={settings.GOOGLE_SAFE_BROWSING_KEY}",
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
            matches = data.get("matches", [])

            if not matches:
                result = GoogleSafeBrowsingResult(available=True, is_safe=True)
            else:
                first = matches[0]
                result = GoogleSafeBrowsingResult(
                    available=True,
                    is_safe=False,
                    threat_type=first.get("threatType"),
                    platform_type=first.get("platformType"),
                    threat_entry_type=first.get("threatEntryType"),
                )

            await cache.set(cache_key, result.model_dump(), ttl=settings.CACHE_GSB_TTL)
            return result

    except Exception as exc:
        logger.warning("gsb_error", url=url, error=str(exc))
        return GoogleSafeBrowsingResult(available=False)
