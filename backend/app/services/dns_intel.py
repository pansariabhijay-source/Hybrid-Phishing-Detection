"""DNS intelligence service — async DNS lookups with A, MX, NS, TXT analysis."""
from __future__ import annotations

import asyncio
import socket
from typing import Any

from ..core.config import get_settings
from ..core.logging import get_logger
from .cache import cache, make_key

logger = get_logger(__name__)
settings = get_settings()


async def lookup(domain: str) -> dict[str, Any]:
    """
    Perform async DNS lookups for A, MX, NS, TXT records.
    Returns a dict with all gathered intel.
    """
    cache_key = make_key("dns", domain)
    cached = await cache.get(cache_key)
    if cached:
        return cached

    result: dict[str, Any] = {
        "a_records": [],
        "mx_records": [],
        "ns_records": [],
        "txt_records": [],
        "spf": None,
        "dmarc": None,
        "dkim_hint": None,
        "asn": None,
    }

    try:
        import aiodns
        resolver = aiodns.DNSResolver(timeout=settings.DNS_TIMEOUT, tries=2)

        async def _safe_query(name: str, qtype: str):
            try:
                return await asyncio.wait_for(
                    resolver.query(name, qtype),
                    timeout=settings.DNS_TIMEOUT
                )
            except Exception:
                return None

        # Parallel DNS queries
        a_coro = _safe_query(domain, "A")
        mx_coro = _safe_query(domain, "MX")
        ns_coro = _safe_query(domain, "NS")
        txt_coro = _safe_query(domain, "TXT")
        dmarc_coro = _safe_query(f"_dmarc.{domain}", "TXT")

        a_res, mx_res, ns_res, txt_res, dmarc_res = await asyncio.gather(
            a_coro, mx_coro, ns_coro, txt_coro, dmarc_coro,
            return_exceptions=True,
        )

        if a_res and not isinstance(a_res, Exception):
            result["a_records"] = [r.host for r in a_res]

        if mx_res and not isinstance(mx_res, Exception):
            result["mx_records"] = [r.host for r in mx_res]

        if ns_res and not isinstance(ns_res, Exception):
            result["ns_records"] = [r.host for r in ns_res]

        if txt_res and not isinstance(txt_res, Exception):
            txts = [" ".join(r.text.decode() if isinstance(t, bytes) else t for t in r.text)
                    for r in txt_res]
            result["txt_records"] = txts
            result["spf"] = next((t for t in txts if "v=spf1" in t.lower()), None)

        if dmarc_res and not isinstance(dmarc_res, Exception):
            dmarc_txts = [" ".join(t.decode() if isinstance(t, bytes) else t for t in r.text)
                          for r in dmarc_res]
            result["dmarc"] = next((t for t in dmarc_txts if "v=dmarc" in t.lower()), None)

    except ImportError:
        # Fallback: synchronous socket (less info but no dep)
        try:
            loop = asyncio.get_event_loop()
            a_records = await loop.run_in_executor(
                None, socket.gethostbyname_ex, domain
            )
            result["a_records"] = list(set(a_records[2]))
        except Exception:
            pass

    await cache.set(cache_key, result, ttl=settings.CACHE_DNS_TTL)
    return result
