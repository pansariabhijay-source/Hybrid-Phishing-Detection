"""OpenPhish feed service — local cache with hourly refresh."""
from __future__ import annotations

import asyncio
import time
from typing import ClassVar

import httpx

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import OpenPhishResult

logger = get_logger(__name__)
settings = get_settings()

_OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"


class _OpenPhishCache:
    """Holds the OpenPhish URL set in memory. Refreshes every hour."""
    _urls: ClassVar[set[str]] = set()
    _last_refresh: ClassVar[float] = 0.0
    _refreshing: ClassVar[bool] = False
    _lock: ClassVar[asyncio.Lock | None] = None

    @classmethod
    def _get_lock(cls) -> asyncio.Lock:
        if cls._lock is None:
            cls._lock = asyncio.Lock()
        return cls._lock

    @classmethod
    async def refresh(cls) -> None:
        async with cls._get_lock():
            if cls._refreshing:
                return
            cls._refreshing = True

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(_OPENPHISH_FEED_URL)
                if resp.status_code == 200:
                    cls._urls = {line.strip() for line in resp.text.splitlines() if line.strip()}
                    cls._last_refresh = time.time()
                    logger.info("openphish_refreshed", count=len(cls._urls))
        except Exception as exc:
            logger.warning("openphish_refresh_failed", error=str(exc))
        finally:
            cls._refreshing = False

    @classmethod
    async def is_listed(cls, url: str) -> bool:
        # Refresh if stale (> 1 hour old)
        if time.time() - cls._last_refresh > settings.CACHE_OPENPHISH_TTL:
            asyncio.create_task(cls.refresh())  # fire-and-forget refresh

        return url in cls._urls or any(url.startswith(listed) for listed in cls._urls)


_openphish_cache = _OpenPhishCache()


async def check(url: str) -> OpenPhishResult:
    listed = await _openphish_cache.is_listed(url)
    return OpenPhishResult(listed=listed)


async def initialize() -> None:
    """Call at startup to pre-warm the OpenPhish cache."""
    await _openphish_cache.refresh()
