"""AbuseIPDB service — IP reputation scoring."""
from __future__ import annotations

import socket

import httpx

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import AbuseIPDBResult
from .cache import cache, make_key

logger = get_logger(__name__)
settings = get_settings()

_ABUSEIPDB_API = "https://api.abuseipdb.com/api/v2/check"


async def check(hostname: str) -> AbuseIPDBResult | None:
    if not settings.ABUSEIPDB_API_KEY:
        return None

    # Resolve hostname to IP
    ip = hostname
    try:
        loop_ip = socket.gethostbyname(hostname)
        ip = loop_ip
    except Exception:
        pass

    cache_key = make_key("abuseipdb", ip)
    cached = await cache.get(cache_key)
    if cached:
        return AbuseIPDBResult(**cached)

    try:
        async with httpx.AsyncClient(timeout=settings.ABUSEIPDB_TIMEOUT) as client:
            resp = await client.get(
                _ABUSEIPDB_API,
                headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": False},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})

            result = AbuseIPDBResult(
                available=True,
                abuse_score=int(data.get("abuseConfidenceScore", 0)),
                country_code=data.get("countryCode"),
                isp=data.get("isp"),
                total_reports=int(data.get("totalReports", 0)),
            )

            await cache.set(cache_key, result.model_dump(), ttl=3600)
            return result

    except Exception as exc:
        logger.warning("abuseipdb_error", ip=ip, error=str(exc))
        return AbuseIPDBResult(available=False)
