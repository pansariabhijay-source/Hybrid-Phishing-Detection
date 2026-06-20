"""Health and readiness endpoints."""
from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import text

from ...core.config import get_settings
from ...core.logging import get_logger
from ...db.session import AsyncSessionFactory
from ...pipeline.stage5_ensemble import _load_model
from ...services.cache import cache

router = APIRouter()
logger = get_logger(__name__)
settings = get_settings()


@router.get("/health")
async def health() -> dict:
    """Kubernetes liveness probe."""
    return {"status": "ok", "version": settings.APP_VERSION}


@router.get("/ready")
async def ready() -> dict:
    """Kubernetes readiness probe — checks all dependencies."""
    checks: dict[str, str] = {}
    overall = "ok"

    # Database
    try:
        async with AsyncSessionFactory() as session:
            await session.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as exc:
        checks["database"] = f"error: {str(exc)[:50]}"
        overall = "degraded"

    # Cache
    try:
        stats = await cache.stats()
        checks["cache"] = "ok"
        checks["cache_backend"] = stats.get("memory", {}).get("backend", "unknown")
    except Exception as exc:
        checks["cache"] = f"error: {str(exc)[:50]}"

    # ML model
    model = _load_model()
    checks["ml_model"] = "ok" if model else "not_loaded"
    if not model:
        checks["ml_model_note"] = "Run ml/training/train_ensemble.py to train the model"

    # LLM
    checks["llm"] = "configured" if settings.llm_available else "no_api_key"

    # Playwright
    try:
        from playwright.async_api import async_playwright
        checks["playwright"] = "installed"
    except ImportError:
        checks["playwright"] = "not_installed (stage3 disabled)"

    return {
        "status": overall,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "checks": checks,
    }
