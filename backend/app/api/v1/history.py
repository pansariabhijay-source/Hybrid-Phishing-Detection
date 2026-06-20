"""History and stats endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ...core.config import get_settings
from ...db.models import Scan
from ...db.session import get_session
from ...schemas.scan import HistoryResponse, ScanSummary, StatsResponse

router = APIRouter()
settings = get_settings()


@router.get("/history", response_model=HistoryResponse)
async def get_history(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    verdict: str | None = Query(default=None),
    session: AsyncSession = Depends(get_session),
) -> HistoryResponse:
    stmt = select(Scan).order_by(Scan.created_at.desc())
    if verdict:
        stmt = stmt.where(Scan.verdict == verdict.upper())

    # Count
    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = (await session.execute(count_stmt)).scalar() or 0

    # Page
    offset = (page - 1) * page_size
    stmt = stmt.offset(offset).limit(page_size)
    rows = (await session.execute(stmt)).scalars().all()

    items = [
        ScanSummary(
            scan_id=row.id,
            url=row.url,
            verdict=row.verdict,
            risk_score=row.risk_score,
            attack_type=row.attack_type,
            targeted_brand=row.targeted_brand,
            scan_duration_ms=row.scan_duration_ms,
            timestamp=row.created_at,
        )
        for row in rows
    ]

    return HistoryResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/stats", response_model=StatsResponse)
async def get_stats(session: AsyncSession = Depends(get_session)) -> StatsResponse:
    # Verdict distribution
    verdict_rows = (
        await session.execute(
            select(Scan.verdict, func.count(Scan.id)).group_by(Scan.verdict)
        )
    ).all()
    verdict_dist = {v: c for v, c in verdict_rows}

    # Top attack types
    attack_rows = (
        await session.execute(
            select(Scan.attack_type, func.count(Scan.id))
            .where(Scan.attack_type.isnot(None))
            .group_by(Scan.attack_type)
            .order_by(func.count(Scan.id).desc())
            .limit(10)
        )
    ).all()
    top_attacks = [{"type": t, "count": c} for t, c in attack_rows]

    # Top targeted brands
    brand_rows = (
        await session.execute(
            select(Scan.targeted_brand, func.count(Scan.id))
            .where(Scan.targeted_brand.isnot(None))
            .group_by(Scan.targeted_brand)
            .order_by(func.count(Scan.id).desc())
            .limit(10)
        )
    ).all()
    top_brands = [{"brand": b, "count": c} for b, c in brand_rows]

    # Averages
    avgs = (
        await session.execute(
            select(func.avg(Scan.risk_score), func.avg(Scan.scan_duration_ms))
        )
    ).one()

    total = sum(verdict_dist.values())

    return StatsResponse(
        total_scans=total,
        verdict_distribution=verdict_dist,
        top_attack_types=top_attacks,
        top_targeted_brands=top_brands,
        avg_risk_score=round(float(avgs[0] or 0), 2),
        avg_scan_duration_ms=round(float(avgs[1] or 0), 1),
        cache_hit_rate=0.0,  # TODO: instrument from cache stats
    )
