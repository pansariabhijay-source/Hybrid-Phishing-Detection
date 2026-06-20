"""
Stage 5 — ML Ensemble

Runs the trained LightGBM/XGBoost/CatBoost stacking ensemble.
Returns a calibrated phishing probability with SHAP feature attributions.

The model is trained by ml/training/train_ensemble.py.
If no model file exists, returns score=50 (neutral) with available=False.
"""
from __future__ import annotations

import os
import pickle
from functools import lru_cache
from pathlib import Path
from time import perf_counter
from typing import Any

import numpy as np

from ..core.config import get_settings
from ..core.logging import get_logger
from ..schemas.scan import (
    ContentResult, EnsembleResult, LLMResult,
    SHAPFeature, URLIntelResult, VisualResult,
)

logger = get_logger(__name__)
settings = get_settings()

MODEL_PATHS = [
    Path(settings.ML_MODEL_PATH),
    Path("./ml/models/ensemble.pkl"),
    Path("../ml/models/ensemble.pkl"),
    Path("optimized_model.pkl"),   # legacy fallback
]


@lru_cache(maxsize=1)
def _load_model() -> dict[str, Any] | None:
    """Load ensemble model. Returns None if not available."""
    for path in MODEL_PATHS:
        if path.exists():
            try:
                with open(path, "rb") as f:
                    obj = pickle.load(f)
                logger.info("ensemble_model_loaded", path=str(path))
                return obj if isinstance(obj, dict) else {"model": obj, "features": [], "version": "legacy"}
            except Exception as exc:
                logger.error("ensemble_load_error", path=str(path), error=str(exc))
    logger.warning("no_ensemble_model_found")
    return None


def _build_feature_vector(
    url: str,
    url_intel: URLIntelResult | None,
    content: ContentResult | None,
    visual: VisualResult | None,
    llm: LLMResult | None,
) -> tuple[np.ndarray | None, list[str]]:
    """
    Builds a 115-dimensional feature vector from all stage outputs.
    Returns (vector, feature_names).
    If insufficient data, returns (None, []).
    """
    # Import the feature extractor from the ML module
    try:
        import sys
        sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))
        from ml.features.feature_pipeline import build_feature_vector
        return build_feature_vector(url, url_intel, content, visual, llm)
    except ImportError:
        pass

    # Fallback: use URL features only (partial vector)
    try:
        from ml.features.url_features import extract_url_features
        url_feats, feat_names = extract_url_features(url)
        return np.array(url_feats, dtype=np.float32), feat_names
    except ImportError:
        pass

    return None, []


def _compute_shap(
    model_obj: dict,
    X: np.ndarray,
    feature_names: list[str],
) -> list[SHAPFeature]:
    """Compute SHAP values for the prediction."""
    shap_values: list[SHAPFeature] = []
    try:
        import shap

        model = model_obj.get("model")
        if model is None:
            return []

        # Get base estimator for SHAP (handles stacking)
        base_model = getattr(model, "estimators_", [model])[0] if hasattr(model, "estimators_") else model

        explainer = shap.TreeExplainer(base_model, feature_perturbation="interventional")
        shap_vals = explainer.shap_values(X)

        # For binary classification, take phishing class values
        if isinstance(shap_vals, list):
            shap_vals = shap_vals[1]

        shap_array = shap_vals[0] if shap_vals.ndim > 1 else shap_vals

        # Get top 10 by absolute value
        indices = np.argsort(np.abs(shap_array))[::-1][:10]
        for idx in indices:
            if idx < len(feature_names):
                sv = float(shap_array[idx])
                shap_values.append(SHAPFeature(
                    feature=feature_names[idx],
                    value=float(X[0][idx]) if X.ndim > 1 else float(X[idx]),
                    shap_value=round(sv, 4),
                    impact="increases_risk" if sv > 0 else "decreases_risk",
                ))
    except Exception as exc:
        logger.debug("shap_computation_failed", error=str(exc))

    return shap_values


# ── Main stage function ───────────────────────────────────────────────────────

async def run(
    url: str,
    url_intel: URLIntelResult | None = None,
    content: ContentResult | None = None,
    visual: VisualResult | None = None,
    llm: LLMResult | None = None,
) -> EnsembleResult:
    t_start = perf_counter()

    model_obj = _load_model()
    if model_obj is None:
        return EnsembleResult(
            score=50.0,
            available=False,
            duration_ms=int((perf_counter() - t_start) * 1000),
        )

    X, feature_names = _build_feature_vector(url, url_intel, content, visual, llm)
    if X is None:
        return EnsembleResult(
            score=50.0,
            available=False,
            duration_ms=int((perf_counter() - t_start) * 1000),
        )

    # Ensure 2D
    if X.ndim == 1:
        X = X.reshape(1, -1)

    model = model_obj.get("model")
    saved_features = model_obj.get("features", feature_names)
    version = model_obj.get("version", "unknown")

    try:
        proba = model.predict_proba(X)

        # Handle legacy model with wrong label encoding
        classes = getattr(model, "classes_", [0, 1])
        phishing_idx = list(classes).index(0) if 0 in classes else 1

        # Check if this is the legacy inverted-label model
        if version == "legacy":
            phishing_prob = float(proba[0][phishing_idx])
        else:
            # New model: label 1 = phishing
            phishing_idx = list(classes).index(1) if 1 in classes else 1
            phishing_prob = float(proba[0][phishing_idx])

        score = phishing_prob * 100

        # Per-model probabilities (if stacking ensemble)
        model_probs: dict[str, float] = {}
        if hasattr(model, "estimators_"):
            for est in model.estimators_[:5]:  # first 5 base models
                try:
                    p = float(est.predict_proba(X)[0][phishing_idx])
                    model_probs[type(est).__name__] = round(p * 100, 2)
                except Exception:
                    pass

        # SHAP values (run in thread to not block event loop)
        import asyncio
        shap_features = await asyncio.get_event_loop().run_in_executor(
            None, _compute_shap, model_obj, X, saved_features or feature_names
        )

        duration_ms = int((perf_counter() - t_start) * 1000)
        logger.info(
            "stage5_complete",
            url=url, score=score, feature_count=len(feature_names),
            version=version, duration_ms=duration_ms
        )

        return EnsembleResult(
            score=round(score, 2),
            available=True,
            model_probabilities=model_probs,
            top_shap_features=shap_features,
            feature_count=len(feature_names),
            duration_ms=duration_ms,
        )

    except Exception as exc:
        logger.error("ensemble_prediction_error", url=url, error=str(exc))
        return EnsembleResult(
            score=50.0,
            available=False,
            duration_ms=int((perf_counter() - t_start) * 1000),
        )
