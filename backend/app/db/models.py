"""SQLAlchemy async models."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncAttrs
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(AsyncAttrs, DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    url: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    url_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    final_url: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Verdict
    verdict: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    # Attack classification
    attack_type: Mapped[str | None] = mapped_column(String(50), nullable=True, index=True)
    targeted_brand: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # Stage scores
    url_intel_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    content_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    visual_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    llm_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    ensemble_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    # Full results (JSONB in PostgreSQL, JSON in SQLite)
    stage_results: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    iocs: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    shap_values: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # Operational
    scan_duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    stages_completed: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    cached: Mapped[bool] = mapped_column(Boolean, default=False)
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # LLM reasoning (large text, stored separately for query efficiency)
    llm_reasoning: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
