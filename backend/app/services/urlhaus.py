"""URLHaus abuse.ch service."""
from __future__ import annotations

import httpx

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import URLHausResult
from .cache import cache, make_key

logger = get_logger(__name__)
settings = get_settings()

_URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/url/"


async def check(url: str) -> URLHausResult:
    cache_key = make_key("urlhaus", url)
    cached = await cache.get(cache_key)
    if cached:
        return URLHausResult(**cached)

    try:
        async with httpx.AsyncClient(timeout=settings.URLHAUS_TIMEOUT) as client:
            resp = await client.post(_URLHAUS_API, data={"url": url})
            resp.raise_for_status()
            data = resp.json()

            query_status = data.get("query_status", "")
            if query_status == "no_results":
                result = URLHausResult(listed=False)
            else:
                url_status = data.get("url_status", "")
                threat = data.get("threat")
                tags = data.get("tags") or []
                result = URLHausResult(
                    listed=True,
                    threat=threat,
                    url_status=url_status,
                    tags=tags[:10],
                )

            ttl = 3600 if result.listed else 300
            await cache.set(cache_key, result.model_dump(), ttl=ttl)
            return result

    except Exception as exc:
        logger.warning("urlhaus_error", url=url, error=str(exc))
        return URLHausResult(listed=False)
