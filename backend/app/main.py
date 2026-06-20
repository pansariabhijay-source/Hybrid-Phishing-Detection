"""
PhishGuard v2 — FastAPI Application Entry Point

Production-grade async phishing detection platform.
"""
from __future__ import annotations

import time
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from .api.v1.router import api_router
from .core.config import get_settings
from .core.exceptions import PhishGuardError
from .core.logging import configure_logging, get_logger
from .db.session import create_tables
from .services import openphish_service

settings = get_settings()
configure_logging(
    log_level=settings.LOG_LEVEL,
    json_logs=settings.is_production,
)
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application startup and shutdown lifecycle."""
    logger.info(
        "startup",
        app=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
    )

    # Create DB tables
    try:
        await create_tables()
    except Exception as exc:
        logger.error("db_init_failed", error=str(exc))

    # Pre-warm OpenPhish feed
    try:
        await openphish_service.initialize()
    except Exception as exc:
        logger.warning("openphish_init_failed", error=str(exc))

    # Load ML model (warm the cache)
    try:
        from .pipeline.stage5_ensemble import _load_model
        model = _load_model()
        if model:
            logger.info("ml_model_ready", version=model.get("version", "unknown"))
        else:
            logger.warning("ml_model_not_found", hint="Run: python ml/training/train_ensemble.py")
    except Exception as exc:
        logger.warning("ml_model_load_warning", error=str(exc))

    logger.info("startup_complete", host=settings.HOST, port=settings.PORT)

    yield  # Application running

    logger.info("shutdown")


# ── Create application ────────────────────────────────────────────────────────

app = FastAPI(
    title="PhishGuard v2",
    description=(
        "Production-grade phishing detection platform with 5-stage analysis pipeline: "
        "URL intelligence, content analysis, visual analysis, LLM reasoning, and ML ensemble."
    ),
    version=settings.APP_VERSION,
    docs_url="/api/docs" if not settings.is_production else None,
    redoc_url="/api/redoc" if not settings.is_production else None,
    openapi_url="/api/openapi.json" if not settings.is_production else None,
    lifespan=lifespan,
)

# ── Middleware ────────────────────────────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1000)


@app.middleware("http")
async def request_timing(request: Request, call_next) -> Response:
    t0 = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    response.headers["X-Request-Time-Ms"] = str(elapsed_ms)
    response.headers["X-PhishGuard-Version"] = settings.APP_VERSION
    return response


@app.middleware("http")
async def rate_limit(request: Request, call_next) -> Response:
    """Simple in-process rate limiting. Use nginx or a proper solution in production."""
    if request.method == "POST" and "/api/v1/scan" in request.url.path:
        from .services.cache import cache, make_key
        ip = request.client.host if request.client else "unknown"
        ip_key = make_key("ratelimit", ip)
        count = await cache.get(ip_key) or 0
        if count >= settings.RATE_LIMIT_PER_MINUTE:
            return JSONResponse(
                status_code=429,
                content={
                    "error": "RATE_LIMIT_EXCEEDED",
                    "message": f"Too many requests. Limit: {settings.RATE_LIMIT_PER_MINUTE}/min",
                    "retry_after": 60,
                },
                headers={"Retry-After": "60"},
            )
        await cache.set(ip_key, count + 1, ttl=60)
    return await call_next(request)


# ── Exception handlers ────────────────────────────────────────────────────────

@app.exception_handler(PhishGuardError)
async def phishguard_error_handler(request: Request, exc: PhishGuardError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": exc.error_code,
            "message": exc.message,
            "details": exc.details if hasattr(exc, "details") else {},
        },
    )


@app.exception_handler(404)
async def not_found_handler(request: Request, exc: Any) -> JSONResponse:
    return JSONResponse(
        status_code=404,
        content={"error": "NOT_FOUND", "message": f"Endpoint {request.url.path} not found"},
    )


@app.exception_handler(500)
async def server_error_handler(request: Request, exc: Any) -> JSONResponse:
    logger.error("unhandled_error", path=str(request.url), error=str(exc))
    return JSONResponse(
        status_code=500,
        content={"error": "INTERNAL_ERROR", "message": "An unexpected error occurred"},
    )


# ── Routes ────────────────────────────────────────────────────────────────────

app.include_router(api_router, prefix="/api/v1")


@app.get("/", include_in_schema=False)
async def root() -> dict:
    return {
        "service": "PhishGuard v2",
        "version": settings.APP_VERSION,
        "docs": "/api/docs",
        "health": "/api/v1/health",
        "scan": "POST /api/v1/scan",
    }


# ── Entrypoint ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        workers=settings.WORKERS,
        log_config=None,  # We handle logging ourselves
        access_log=False,
    )
