"""VirusTotal v3 API service."""
from __future__ import annotations

import base64

import httpx

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import VirusTotalResult
from .cache import cache, make_key

logger = get_logger(__name__)
settings = get_settings()

_VT_BASE = "https://www.virustotal.com/api/v3"


async def check(url: str) -> VirusTotalResult | None:
    if not settings.vt_available:
        return None

    cache_key = make_key("vt", url)
    cached = await cache.get(cache_key)
    if cached:
        return VirusTotalResult(**cached)

    # VT uses base64(url) as the resource ID
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    try:
        async with httpx.AsyncClient(timeout=settings.VT_TIMEOUT) as client:
            resp = await client.get(
                f"{_VT_BASE}/urls/{url_id}",
                headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
            )

            if resp.status_code == 404:
                # URL not in VT — submit for analysis
                await client.post(
                    f"{_VT_BASE}/urls",
                    headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
                    data={"url": url},
                )
                result = VirusTotalResult(available=True)
                await cache.set(cache_key, result.model_dump(), ttl=60)
                return result

            if resp.status_code != 200:
                return VirusTotalResult(available=False)

            data = resp.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            results = data.get("data", {}).get("attributes", {}).get("last_analysis_results", {})
            permalink = data.get("data", {}).get("links", {}).get("self", "")

            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))
            undetected = int(stats.get("undetected", 0))
            total = malicious + suspicious + harmless + undetected

            engines_flagging = [
                engine for engine, detail in results.items()
                if detail.get("category") in ("malicious", "phishing")
            ][:10]

            vt_result = VirusTotalResult(
                available=True,
                malicious=malicious,
                suspicious=suspicious,
                harmless=harmless,
                undetected=undetected,
                detection_ratio=round(malicious / max(total, 1), 3),
                permalink=permalink,
                engines_flagging=engines_flagging,
            )

            await cache.set(cache_key, vt_result.model_dump(), ttl=settings.CACHE_VT_TTL)
            return vt_result

    except Exception as exc:
        logger.warning("virustotal_error", url=url, error=str(exc))
        return VirusTotalResult(available=False)
