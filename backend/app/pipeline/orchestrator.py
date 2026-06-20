"""
Pipeline Orchestrator

Coordinates all 5 stages. Stages run concurrently where safe.
Handles timeouts, errors, and graceful degradation per stage.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import (
    ContentResult, EnsembleResult, LLMResult,
    PipelineStages, ScanRequest, ScanResult,
    URLIntelResult, VisualResult,
)
from . import aggregator, stage1_url_intel, stage2_content, stage3_visual, stage4_llm, stage5_ensemble

logger = get_logger(__name__)
settings = get_settings()


async def _run_stage(name: str, coro, timeout: float) -> tuple[str, object | None]:
    """Run a single stage with timeout and error isolation."""
    try:
        result = await asyncio.wait_for(coro, timeout=timeout)
        logger.debug(f"stage_done", stage=name)
        return name, result
    except asyncio.TimeoutError:
        logger.warning("stage_timeout", stage=name, timeout=timeout)
        return name, None
    except Exception as exc:
        logger.error("stage_error", stage=name, error=str(exc))
        return name, None


async def scan(request: ScanRequest, client_ip: str | None = None) -> ScanResult:
    """
    Execute the full detection pipeline for a URL.

    Stage execution strategy:
    - Stage 1 (URL Intel): Always runs first — provides context for other stages
    - Stage 2 (Content) + Stage 3 (Visual): Run concurrently after Stage 1
    - Stage 4 (LLM): Runs concurrently, but waits for Stage 1+2 context
    - Stage 5 (Ensemble): Runs after all stages complete (needs feature vector)
    - Aggregator: Runs last with all available results
    """
    t_total = perf_counter()
    scan_id = uuid4()
    url = request.url
    mode = request.mode

    logger.info("scan_start", scan_id=str(scan_id), url=url, mode=mode)

    # ── Stage 1 — URL Intelligence (always first) ─────────────────────
    url_intel: URLIntelResult | None = None
    if settings.STAGE1_ENABLED:
        _, url_intel = await _run_stage(
            "stage1_url_intel",
            stage1_url_intel.run(url, request_ip=client_ip),
            timeout=settings.PIPELINE_TIMEOUT * 0.4,
        )

        # If URL shortener, swap URL to final destination for subsequent stages
        if url_intel and url_intel.is_url_shortener and url_intel.final_url:
            url = url_intel.final_url
            logger.info("url_shortener_expanded", original=request.url, final=url)

    # ── Stages 2, 3, 4 — Run concurrently ────────────────────────────
    content: ContentResult | None = None
    visual: VisualResult | None = None
    llm: LLMResult | None = None

    concurrent_tasks = {}

    if settings.STAGE2_ENABLED and mode != "fast":
        concurrent_tasks["content"] = asyncio.create_task(
            stage2_content.run(url)
        )

    if settings.STAGE3_ENABLED and mode == "deep":
        concurrent_tasks["visual"] = asyncio.create_task(
            stage3_visual.run(url)
        )

    if settings.STAGE4_ENABLED and mode in ("full", "deep") and settings.llm_available:
        # LLM starts with what we have from Stage 1
        concurrent_tasks["llm"] = asyncio.create_task(
            stage4_llm.run(url, url_intel=url_intel, content=None, visual=None)
        )

    # Wait for all concurrent stages
    if concurrent_tasks:
        done, pending = await asyncio.wait(
            concurrent_tasks.values(),
            timeout=settings.PIPELINE_TIMEOUT * 0.5,
            return_when=asyncio.ALL_COMPLETED,
        )
        for task in pending:
            task.cancel()

        # Map results back
        for name, task in concurrent_tasks.items():
            if task in done and not task.cancelled():
                try:
                    result = task.result()
                    if name == "content":
                        content = result
                    elif name == "visual":
                        visual = result
                    elif name == "llm":
                        llm = result
                except Exception as exc:
                    logger.error("concurrent_stage_error", stage=name, error=str(exc))

    # If LLM is in deep mode and we now have content/visual, re-run with full context
    if mode == "deep" and settings.STAGE4_ENABLED and settings.llm_available:
        if content or visual:  # re-run with richer context
            _, llm = await _run_stage(
                "stage4_llm_enriched",
                stage4_llm.run(url, url_intel=url_intel, content=content, visual=visual),
                timeout=settings.LLM_TIMEOUT + 5,
            )

    # ── Stage 5 — ML Ensemble (uses all previous stage outputs) ──────
    ensemble: EnsembleResult | None = None
    if settings.STAGE5_ENABLED and settings.ML_ENABLED:
        _, ensemble = await _run_stage(
            "stage5_ensemble",
            stage5_ensemble.run(url, url_intel=url_intel, content=content, visual=visual, llm=llm),
            timeout=30.0,
        )

    # ── Aggregate ─────────────────────────────────────────────────────
    agg = aggregator.aggregate(url, url_intel, content, visual, llm, ensemble)

    total_ms = int((perf_counter() - t_total) * 1000)
    logger.info(
        "scan_complete",
        scan_id=str(scan_id),
        url=request.url,
        verdict=agg.verdict,
        score=agg.risk_score,
        confidence=agg.confidence,
        duration_ms=total_ms,
        stages=agg.stages_completed,
    )

    return ScanResult(
        scan_id=scan_id,
        url=request.url,
        final_url=url if url != request.url else None,
        verdict=agg.verdict,
        risk_score=agg.risk_score,
        confidence=agg.confidence,
        attack_type=agg.attack_type,
        targeted_brand=agg.targeted_brand,
        stages=PipelineStages(
            url_intel=url_intel,
            content=content,
            visual=visual,
            llm=llm,
            ensemble=ensemble,
        ),
        iocs=agg.iocs,
        stages_completed=agg.stages_completed,
        scan_duration_ms=total_ms,
        cached=False,
        timestamp=datetime.now(timezone.utc),
    )
