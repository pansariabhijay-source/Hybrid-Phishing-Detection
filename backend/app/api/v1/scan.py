"""Scan API endpoint."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from ...core.config import get_settings
from ...core.exceptions import URLValidationError
from ...core.logging import get_logger
from ...db.models import Scan
from ...db.session import get_session
from ...pipeline import orchestrator
from ...schemas.scan import ScanRequest, ScanResult
from ...services.cache import cache, make_key

logger = get_logger(__name__)
settings = get_settings()
router = APIRouter()


def _url_hash(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()


@router.post("/scan", response_model=ScanResult, summary="Scan a URL for phishing")
async def scan_url(
    request: Request,
    body: ScanRequest,
    session: AsyncSession = Depends(get_session),
) -> ScanResult:
    """
    Submit a URL for full phishing analysis.

    **Modes:**
    - `fast`: URL intelligence + ML ensemble (~2s)
    - `full`: All stages except LLM (~8s) — **default**
    - `deep`: All stages including LLM analysis (~15-25s)
    """
    client_ip = request.client.host if request.client else None
    url = body.url

    # ── Cache check ───────────────────────────────────────────────────
    cache_key = make_key(f"scan:{body.mode}", url)
    cached_raw = await cache.get(cache_key)
    if cached_raw and isinstance(cached_raw, dict):
        logger.info("cache_hit", url=url, mode=body.mode)
        cached_raw["cached"] = True
        return ScanResult(**cached_raw)

    # ── Run pipeline ──────────────────────────────────────────────────
    try:
        result = await orchestrator.scan(body, client_ip=client_ip)
    except URLValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception as exc:
        logger.error("scan_api_error", url=url, error=str(exc))
        raise HTTPException(status_code=500, detail="Scan failed — please try again")

    # ── Persist to database ───────────────────────────────────────────
    try:
        stages = result.stages
        db_record = Scan(
            id=str(result.scan_id),
            url=result.url,
            url_hash=_url_hash(result.url),
            final_url=result.final_url,
            verdict=result.verdict,
            risk_score=result.risk_score,
            confidence=result.confidence,
            attack_type=result.attack_type,
            targeted_brand=result.targeted_brand,
            url_intel_score=stages.url_intel.score if stages.url_intel else None,
            content_score=stages.content.score if stages.content else None,
            visual_score=stages.visual.score if stages.visual else None,
            llm_score=stages.llm.score if stages.llm else None,
            ensemble_score=stages.ensemble.score if stages.ensemble else None,
            stage_results=result.model_dump(exclude={"stages": {"llm": {"reasoning"}}},
                                            mode="json"),
            iocs=[ioc.model_dump() for ioc in result.iocs],
            scan_duration_ms=result.scan_duration_ms,
            stages_completed=result.stages_completed,
            cached=False,
            ip_hash=hashlib.sha256(client_ip.encode()).hexdigest() if client_ip else None,
            llm_reasoning=stages.llm.reasoning if stages.llm else None,
            created_at=result.timestamp,
        )
        session.add(db_record)
        await session.commit()
    except Exception as exc:
        logger.error("db_persist_error", url=url, error=str(exc))
        # Don't fail the scan if DB write fails

    # ── Cache the result ──────────────────────────────────────────────
    try:
        await cache.set(
            cache_key,
            result.model_dump(mode="json"),
            ttl=settings.CACHE_SCAN_TTL,
        )
    except Exception:
        pass

    return result


@router.get("/scan/{scan_id}", response_model=ScanResult, summary="Get scan result by ID")
async def get_scan(
    scan_id: str,
    session: AsyncSession = Depends(get_session),
) -> ScanResult:
    from sqlalchemy import select
    stmt = select(Scan).where(Scan.id == scan_id)
    row = (await session.execute(stmt)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    data = row.stage_results
    if not data:
        raise HTTPException(status_code=404, detail="Scan data not found")
    return ScanResult(**data)
