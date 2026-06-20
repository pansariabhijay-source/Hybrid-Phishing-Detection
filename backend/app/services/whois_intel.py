"""WHOIS intelligence — domain age, registrar, country."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from ..core.config import get_settings
from ..core.logging import get_logger
from .cache import cache, make_key

logger = get_logger(__name__)
settings = get_settings()


async def lookup(domain: str) -> dict[str, Any]:
    cache_key = make_key("whois", domain)
    cached = await cache.get(cache_key)
    if cached:
        return cached

    result: dict[str, Any] = {
        "age_days": None,
        "created": None,
        "updated": None,
        "expires": None,
        "registrar": None,
        "country": None,
    }

    try:
        loop = asyncio.get_event_loop()
        whois_data = await asyncio.wait_for(
            loop.run_in_executor(None, _sync_whois, domain),
            timeout=settings.WHOIS_TIMEOUT,
        )
        result.update(whois_data)
    except Exception as exc:
        logger.debug("whois_failed", domain=domain, error=str(exc))

    await cache.set(cache_key, result, ttl=settings.CACHE_WHOIS_TTL)
    return result


def _sync_whois(domain: str) -> dict[str, Any]:
    try:
        import whois as python_whois
        w = python_whois.whois(domain)
    except ImportError:
        try:
            import pythonwhois
            w = type("W", (), pythonwhois.get_whois(domain))()
        except Exception:
            return {}
    except Exception:
        return {}

    result: dict[str, Any] = {}

    created = w.creation_date
    if isinstance(created, list):
        created = created[0]

    if created:
        if not created.tzinfo:
            created = created.replace(tzinfo=timezone.utc)
        result["created"] = created.isoformat()
        age = datetime.now(timezone.utc) - created
        result["age_days"] = age.days

    updated = w.updated_date
    if isinstance(updated, list):
        updated = updated[0]
    if updated:
        result["updated"] = str(updated)

    expires = w.expiration_date
    if isinstance(expires, list):
        expires = expires[0]
    if expires:
        result["expires"] = str(expires)

    registrar = w.registrar
    if isinstance(registrar, list):
        registrar = registrar[0]
    result["registrar"] = registrar

    country = w.country
    if isinstance(country, list):
        country = country[0]
    result["country"] = country

    return result
