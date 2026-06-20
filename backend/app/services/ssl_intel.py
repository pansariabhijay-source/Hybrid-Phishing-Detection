"""SSL certificate intelligence."""
from __future__ import annotations

import asyncio
import ssl
import socket
from datetime import datetime, timezone
from typing import Any

from ..core.config import get_settings
from ..core.logging import get_logger
from .cache import cache, make_key

logger = get_logger(__name__)
settings = get_settings()


async def check(hostname: str, port: int = 443) -> dict[str, Any]:
    if not hostname or hostname.replace(".", "").isdigit():
        return {"valid": False, "status": "IP address — no hostname"}

    cache_key = make_key("ssl", hostname)
    cached = await cache.get(cache_key)
    if cached:
        return cached

    result: dict[str, Any] = {
        "valid": False,
        "status": "Unknown",
        "issuer": None,
        "subject": None,
        "expires": None,
        "days_valid": None,
        "is_wildcard": False,
        "san_domains": [],
    }

    try:
        loop = asyncio.get_event_loop()
        cert_info = await asyncio.wait_for(
            loop.run_in_executor(None, _sync_ssl_check, hostname, port),
            timeout=settings.SSL_TIMEOUT,
        )
        result.update(cert_info)
    except asyncio.TimeoutError:
        result["status"] = "Timeout"
    except Exception as exc:
        result["status"] = f"Error: {str(exc)[:50]}"

    await cache.set(cache_key, result, ttl=settings.CACHE_SSL_TTL)
    return result


def _sync_ssl_check(hostname: str, port: int = 443) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError:
        return {"valid": False, "status": "Certificate verification failed"}
    except ConnectionRefusedError:
        return {"valid": False, "status": "Connection refused"}
    except Exception as exc:
        return {"valid": False, "status": str(exc)[:60]}

    not_after = cert.get("notAfter", "")
    try:
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_valid = (expiry - datetime.now(timezone.utc)).days
    except Exception:
        expiry = None
        days_valid = None

    issuer_dict = dict(x[0] for x in cert.get("issuer", []))
    subject_dict = dict(x[0] for x in cert.get("subject", []))

    san = cert.get("subjectAltName", [])
    san_domains = [v for t, v in san if t == "DNS"]
    is_wildcard = any(v.startswith("*.") for v in san_domains)

    return {
        "valid": True if days_valid is None or days_valid > 0 else False,
        "status": "Valid" if days_valid and days_valid > 0 else "Expired",
        "issuer": issuer_dict.get("organizationName") or issuer_dict.get("commonName"),
        "subject": subject_dict.get("commonName"),
        "expires": expiry.isoformat() if expiry else None,
        "days_valid": days_valid,
        "is_wildcard": is_wildcard,
        "san_domains": san_domains[:10],
    }
