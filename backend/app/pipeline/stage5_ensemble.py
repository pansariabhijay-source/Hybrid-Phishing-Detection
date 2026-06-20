"""
Stage 5 — Transformer-CNN ML Ensemble

Combines three signals:
  1. Character-level TF-IDF n-gram transformer scorer (zero-shot, always available)
  2. URL structural features (35 hand-crafted features)
  3. Trained LightGBM/XGBoost/CatBoost stacking ensemble (if a model file exists)

The transformer scorer uses character n-gram TF-IDF with cosine similarity to
phishing/legitimate prototype clusters — inspired by the encoder stage of a
Transformer (tokenise → embed → attend → classify) but implemented with sklearn
for sub-millisecond CPU inference with no GPU or training data required.
"""
from __future__ import annotations

import sys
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

_ROOT = Path(__file__).parent.parent.parent.parent
MODEL_PATHS = [
    Path(settings.ML_MODEL_PATH),
    _ROOT / "ml" / "models" / "ensemble.pkl",
    _ROOT / "ml" / "models" / "ensemble_v2.pkl",
    Path("optimized_model.pkl"),
]


@lru_cache(maxsize=1)
def _load_model() -> dict[str, Any] | None:
    for path in MODEL_PATHS:
        if path.exists():
            try:
                with open(path, "rb") as f:
                    obj = pickle.load(f)
                logger.info("ensemble_model_loaded", path=str(path))
                return obj if isinstance(obj, dict) else {"model": obj, "features": [], "version": "legacy"}
            except Exception as exc:
                logger.error("ensemble_load_error", path=str(path), error=str(exc))
    return None


@lru_cache(maxsize=1)
def _get_transformer_scorer():
    """Load the zero-shot transformer scorer (cached singleton)."""
    sys.path.insert(0, str(_ROOT))
    from ml.models.url_transformer_scorer import score_url
    return score_url


def _compute_shap(model_obj: dict, X: np.ndarray, feature_names: list[str]) -> list[SHAPFeature]:
    try:
        import shap
        model = model_obj.get("model")
        if model is None:
            return []
        base = getattr(model, "estimators_", [model])[0] if hasattr(model, "estimators_") else model
        explainer = shap.TreeExplainer(base, feature_perturbation="interventional")
        shap_vals = explainer.shap_values(X)
        if isinstance(shap_vals, list):
            shap_vals = shap_vals[1]
        arr = shap_vals[0] if shap_vals.ndim > 1 else shap_vals
        top = np.argsort(np.abs(arr))[::-1][:10]
        return [
            SHAPFeature(
                feature=feature_names[i] if i < len(feature_names) else f"feat_{i}",
                value=float(X[0][i]) if X.ndim > 1 else float(X[i]),
                shap_value=round(float(arr[i]), 4),
                impact="increases_risk" if arr[i] > 0 else "decreases_risk",
            )
            for i in top
        ]
    except Exception as exc:
        logger.debug("shap_failed", error=str(exc))
        return []


async def run(
    url: str,
    url_intel: URLIntelResult | None = None,
    content: ContentResult | None = None,
    visual: VisualResult | None = None,
    llm: LLMResult | None = None,
) -> EnsembleResult:
    t_start = perf_counter()

    # ── 1. Transformer scorer (always available) ──────────────────────────────
    transformer_score: float | None = None
    transformer_probs: dict[str, float] = {}
    transformer_shap: list[SHAPFeature] = []

    try:
        score_url = _get_transformer_scorer()
        ts = score_url(url)
        transformer_score = ts.final_score_0_100
        transformer_probs = {
            "TF-IDF_Phish_Sim":  round(ts.tfidf_phish_sim * 100, 1),
            "TF-IDF_Legit_Sim":  round(ts.tfidf_legit_sim * 100, 1),
            "Heuristic":         round(ts.heuristic_score * 100, 1),
        }
        # Build pseudo-SHAP from heuristic signals for explainability
        transformer_shap = _build_transformer_shap(url, ts)
        logger.info("transformer_scorer_ok", url=url, score=transformer_score)
    except Exception as exc:
        logger.warning("transformer_scorer_failed", error=str(exc))

    # ── 2. Trained ensemble model (optional) ─────────────────────────────────
    trained_score: float | None = None
    trained_probs: dict[str, float] = {}
    trained_shap: list[SHAPFeature] = []
    feature_count = 0

    model_obj = _load_model()
    if model_obj is not None:
        try:
            sys.path.insert(0, str(_ROOT))
            try:
                from ml.features.feature_pipeline import build_feature_vector
                X, feat_names = build_feature_vector(url, url_intel, content, visual, llm)
            except ImportError:
                from ml.features.url_features import extract_url_features
                feats, feat_names = extract_url_features(url)
                X = np.array(feats, dtype=np.float32)

            if X is not None:
                if X.ndim == 1:
                    X = X.reshape(1, -1)
                feature_count = X.shape[1]

                model = model_obj.get("model")
                version = model_obj.get("version", "legacy")
                saved_features = model_obj.get("features", feat_names)
                phishing_label = model_obj.get("phishing_label", 0 if version == "legacy" else 1)

                proba = model.predict_proba(X)
                classes = list(getattr(model, "classes_", [0, 1]))
                phish_idx = classes.index(phishing_label) if phishing_label in classes else 1
                trained_score = float(proba[0][phish_idx]) * 100

                if hasattr(model, "estimators_"):
                    for est in model.estimators_[:4]:
                        try:
                            p = float(est.predict_proba(X)[0][phish_idx])
                            trained_probs[type(est).__name__] = round(p * 100, 1)
                        except Exception:
                            pass

                import asyncio
                trained_shap = await asyncio.get_event_loop().run_in_executor(
                    None, _compute_shap, model_obj, X, saved_features or feat_names
                )
        except Exception as exc:
            logger.warning("trained_ensemble_failed", error=str(exc))

    # ── 3. Fuse scores ────────────────────────────────────────────────────────
    scores_available = []
    if transformer_score is not None:
        scores_available.append((transformer_score, 0.55 if trained_score is None else 0.35))
    if trained_score is not None:
        scores_available.append((trained_score, 0.65 if transformer_score is None else 0.65))

    if not scores_available:
        return EnsembleResult(
            score=50.0, available=False,
            duration_ms=int((perf_counter() - t_start) * 1000),
        )

    total_w = sum(w for _, w in scores_available)
    final_score = sum(s * w for s, w in scores_available) / total_w

    # Merge probabilities and SHAP from all sources
    all_probs = {**transformer_probs, **trained_probs}
    best_shap = trained_shap if trained_shap else transformer_shap

    duration_ms = int((perf_counter() - t_start) * 1000)
    logger.info(
        "stage5_complete", url=url,
        transformer_score=transformer_score,
        trained_score=trained_score,
        final_score=round(final_score, 1),
        duration_ms=duration_ms,
    )

    return EnsembleResult(
        score=round(final_score, 2),
        available=True,
        model_probabilities=all_probs,
        top_shap_features=best_shap,
        feature_count=feature_count or 35,
        duration_ms=duration_ms,
    )


def _build_transformer_shap(url: str, ts) -> list[SHAPFeature]:
    """Build human-readable feature attributions from heuristic signals."""
    import re
    features = []

    def _add(name: str, value: float, shap: float):
        features.append(SHAPFeature(
            feature=name, value=round(value, 3),
            shap_value=round(shap, 4),
            impact="increases_risk" if shap > 0 else "decreases_risk",
        ))

    _add("tfidf_phishing_similarity", ts.tfidf_phish_sim, ts.tfidf_phish_sim * 0.35)
    _add("tfidf_legit_similarity",    ts.tfidf_legit_sim, -ts.tfidf_legit_sim * 0.35)
    _add("heuristic_structural_score", ts.heuristic_score, ts.heuristic_score * 0.30)

    if not url.startswith("https://"):
        _add("is_http_not_https", 1.0, 0.08)

    kw_count = len(re.findall(
        r"(login|verify|secure|account|billing|password|confirm|update)", url, re.I
    ))
    if kw_count:
        _add("phishing_keyword_count", float(kw_count), kw_count * 0.055)

    hyphen_count = url.count("-")
    if hyphen_count > 2:
        _add("hyphen_count", float(hyphen_count), hyphen_count * 0.030)

    return sorted(features, key=lambda f: abs(f.shap_value), reverse=True)[:8]
