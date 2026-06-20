"""
Cache service — Redis with in-memory fallback.

Tries Redis first; falls back to a TTL-aware LRU dict if Redis
is not available. The fallback is process-local (not shared across workers).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import OrderedDict
from typing import Any

from ..core.config import get_settings
from ..core.logging import get_logger

logger = get_logger(__name__)
settings = get_settings()

_PREFIX = "phishguard"


def make_key(namespace: str, url: str) -> str:
    digest = hashlib.sha256(url.encode()).hexdigest()
    return f"{_PREFIX}:{namespace}:{digest}"


# ── In-memory fallback ────────────────────────────────────────────────────────

class _MemoryCache:
    def __init__(self, max_size: int = 10000) -> None:
        self._store: OrderedDict[str, tuple[Any, float]] = OrderedDict()
        self._max_size = max_size
        self._lock = asyncio.Lock()

    async def get(self, key: str) -> Any | None:
        async with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            value, expiry = entry
            if expiry and time.time() > expiry:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return value

    async def set(self, key: str, value: Any, ttl: int = 300) -> None:
        async with self._lock:
            expiry = time.time() + ttl if ttl > 0 else 0.0
            self._store[key] = (value, expiry)
            self._store.move_to_end(key)
            if len(self._store) > self._max_size:
                self._store.popitem(last=False)

    async def delete(self, key: str) -> None:
        async with self._lock:
            self._store.pop(key, None)

    async def stats(self) -> dict:
        return {"backend": "memory", "size": len(self._store), "max_size": self._max_size}


# ── Redis wrapper ─────────────────────────────────────────────────────────────

class _RedisCache:
    def __init__(self, url: str) -> None:
        self._url = url
        self._client = None

    async def _connect(self):
        if self._client is None:
            try:
                import redis.asyncio as aioredis
                self._client = aioredis.from_url(self._url, decode_responses=True)
                await self._client.ping()
                logger.info("redis_connected", url=self._url)
            except Exception as exc:
                logger.warning("redis_connect_failed", error=str(exc))
                self._client = None
                raise

    async def get(self, key: str) -> Any | None:
        try:
            await self._connect()
            raw = await self._client.get(key)
            if raw is None:
                return None
            return json.loads(raw)
        except Exception:
            return None

    async def set(self, key: str, value: Any, ttl: int = 300) -> None:
        try:
            await self._connect()
            serialised = json.dumps(value, default=str)
            await self._client.setex(key, ttl, serialised)
        except Exception:
            pass

    async def delete(self, key: str) -> None:
        try:
            await self._connect()
            await self._client.delete(key)
        except Exception:
            pass

    async def stats(self) -> dict:
        try:
            await self._connect()
            info = await self._client.info("memory")
            return {
                "backend": "redis",
                "used_memory_human": info.get("used_memory_human"),
                "connected_clients": info.get("connected_clients"),
            }
        except Exception:
            return {"backend": "redis", "status": "disconnected"}


# ── Unified cache interface ────────────────────────────────────────────────────

class CacheService:
    """
    Unified cache. Uses Redis when available; falls back to in-memory.
    Both backends are async-native.
    """

    def __init__(self) -> None:
        self._memory = _MemoryCache(max_size=settings.CACHE_MAX_SIZE)
        self._redis: _RedisCache | None = None
        self._use_redis = settings.REDIS_ENABLED

        if self._use_redis:
            self._redis = _RedisCache(settings.REDIS_URL)

    async def get(self, key: str) -> Any | None:
        if self._use_redis and self._redis:
            try:
                val = await self._redis.get(key)
                if val is not None:
                    return val
            except Exception:
                pass
        return await self._memory.get(key)

    async def set(self, key: str, value: Any, ttl: int = 300) -> None:
        if self._use_redis and self._redis:
            try:
                await self._redis.set(key, value, ttl=ttl)
            except Exception:
                pass
        await self._memory.set(key, value, ttl=ttl)

    async def delete(self, key: str) -> None:
        if self._use_redis and self._redis:
            await self._redis.delete(key)
        await self._memory.delete(key)

    async def get_json(self, key: str) -> dict | None:
        val = await self.get(key)
        return val if isinstance(val, dict) else None

    async def set_json(self, key: str, value: dict, ttl: int = 300) -> None:
        await self.set(key, value, ttl=ttl)

    async def stats(self) -> dict:
        mem_stats = await self._memory.stats()
        if self._use_redis and self._redis:
            redis_stats = await self._redis.stats()
            return {"memory": mem_stats, "redis": redis_stats}
        return {"memory": mem_stats}


# Singleton
cache = CacheService()
