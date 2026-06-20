import time
import threading
import hashlib
from config import CACHE_TTL_SECONDS, CACHE_MAX_ENTRIES


class TTLCache:
    """Thread-safe in-memory cache with per-entry TTL and LRU eviction."""

    def __init__(self, ttl: int = CACHE_TTL_SECONDS, max_size: int = CACHE_MAX_ENTRIES):
        self._store: dict = {}
        self._ttl = ttl
        self._max_size = max_size
        self._lock = threading.Lock()

    def _is_valid(self, entry: dict) -> bool:
        return (time.monotonic() - entry["ts"]) < self._ttl

    def get(self, key: str):
        with self._lock:
            entry = self._store.get(key)
            if entry and self._is_valid(entry):
                entry["hits"] += 1
                return entry["value"]
            if entry:
                del self._store[key]
            return None

    def set(self, key: str, value) -> None:
        with self._lock:
            if len(self._store) >= self._max_size:
                # Evict the least-recently-hit entry
                oldest = min(
                    self._store,
                    key=lambda k: (self._store[k]["hits"], self._store[k]["ts"]),
                )
                del self._store[oldest]
            self._store[key] = {"value": value, "ts": time.monotonic(), "hits": 0}

    def delete(self, key: str) -> None:
        with self._lock:
            self._store.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def stats(self) -> dict:
        with self._lock:
            return {"size": len(self._store), "max_size": self._max_size, "ttl": self._ttl}


def make_key(prefix: str, url: str) -> str:
    digest = hashlib.sha256(url.encode()).hexdigest()[:20]
    return f"{prefix}:{digest}"


# Singleton cache instance shared across the app
cache = TTLCache()
