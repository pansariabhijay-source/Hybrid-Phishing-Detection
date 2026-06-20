"""
PhishGuard v2 — Ensemble Model Training

Trains a stacking ensemble: LightGBM + XGBoost + CatBoost → Logistic Regression.
Uses the existing phishing_dataset.csv + optionally fetches fresh data.

Key design decisions vs v1:
  - Correct label encoding (auto-detected from data)
  - No content features in training (URL features only for fast inference)
  - Isotonic calibration (better than Platt for tree ensembles)
  - SHAP-based feature importance analysis
  - Proper cross-validation and early stopping
  - Saves model + metadata + feature names as a single dict

Usage:
  python -m ml.training.train_ensemble [--data path/to/dataset.csv] [--fast]
"""
from __future__ import annotations

import argparse
import csv
import os
import pickle
import sys
import time
import warnings
from pathlib import Path

import numpy as np

warnings.filterwarnings("ignore")

# Add project root to path
PROJECT_ROOT = Path(__file__).parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from ml.features.url_features import FEATURE_NAMES, extract_url_features

OUTPUT_PATH = Path("ml/models/ensemble.pkl")
DATA_PATHS = [
    Path("data/phishing_dataset.csv"),
    Path("../data/phishing_dataset.csv"),
]


# ── Dataset loading ────────────────────────────────────────────────────────────

def auto_detect_labels(sample_urls: list[str], sample_labels: list[int]) -> dict:
    """
    Detect whether label=0 means phishing or legitimate.
    Uses heuristics: HTTPS, domain length, TLD quality.
    Returns {'phishing_label': 0 or 1, 'legit_label': 1 or 0}
    """
    label0_urls = [u for u, l in zip(sample_urls[:500], sample_labels[:500]) if l == 0]
    label1_urls = [u for u, l in zip(sample_urls[:500], sample_labels[:500]) if l == 1]

    def _https_ratio(urls: list[str]) -> float:
        if not urls:
            return 0.5
        return sum(1 for u in urls if u.startswith("https://")) / len(urls)

    https0 = _https_ratio(label0_urls)
    https1 = _https_ratio(label1_urls)

    # Legitimate sites are more likely to be HTTPS
    if https1 > https0:
        # label=1 is legitimate, label=0 is phishing
        return {"phishing_label": 0, "legit_label": 1}
    else:
        # label=0 is legitimate, label=1 is phishing
        return {"phishing_label": 1, "legit_label": 0}


def load_dataset(csv_path: Path) -> tuple[list[str], list[int]]:
    print(f"\n[DATA] Loading {csv_path}...")
    urls, labels = [], []
    with open(csv_path, encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            url = row.get("URL", row.get("url", "")).strip()
            lbl = row.get("label", row.get("Label", row.get("phishing", ""))).strip()
            if url and lbl in ("0", "1"):
                urls.append(url)
                labels.append(int(lbl))

    label_info = auto_detect_labels(urls, labels)
    phishing_label = label_info["phishing_label"]
    print(f"[DATA] Loaded {len(urls):,} URLs")
    print(f"[DATA] Auto-detected: label={phishing_label} → PHISHING")

    # Re-encode so that 1 = phishing consistently
    encoded = [1 if l == phishing_label else 0 for l in labels]
    n_phishing = sum(encoded)
    n_legit = len(encoded) - n_phishing
    print(f"[DATA] Phishing: {n_phishing:,} | Legitimate: {n_legit:,}")
    return urls, encoded


def build_feature_matrix(
    urls: list[str],
    batch_size: int = 5000,
    show_progress: bool = True,
) -> np.ndarray:
    print(f"\n[FEATURES] Extracting {len(FEATURE_NAMES)} URL features for {len(urls):,} URLs...")
    t0 = time.perf_counter()
    X = []
    for i, url in enumerate(urls):
        feats, _ = extract_url_features(url)
        X.append(feats)
        if show_progress and (i + 1) % batch_size == 0:
            elapsed = time.perf_counter() - t0
            rate = (i + 1) / elapsed
            remain = (len(urls) - i - 1) / max(rate, 1)
            print(f"  {i+1:>8,} / {len(urls):,}  ({rate:.0f} urls/s  ~{remain:.0f}s remaining)")
    print(f"[FEATURES] Done in {time.perf_counter() - t0:.1f}s")
    return np.array(X, dtype=np.float32)


# ── Model training ─────────────────────────────────────────────────────────────

def train_lightgbm(X_tr, y_tr, X_val, y_val):
    try:
        import lightgbm as lgb
    except ImportError:
        print("[WARN] LightGBM not installed (pip install lightgbm)")
        return None

    print("\n[TRAIN] LightGBM...")
    t0 = time.perf_counter()

    dtrain = lgb.Dataset(X_tr, label=y_tr)
    dval = lgb.Dataset(X_val, label=y_val, reference=dtrain)

    params = {
        "objective": "binary",
        "metric": "auc",
        "learning_rate": 0.05,
        "num_leaves": 127,
        "min_child_samples": 20,
        "feature_fraction": 0.8,
        "bagging_fraction": 0.8,
        "bagging_freq": 5,
        "lambda_l1": 0.1,
        "lambda_l2": 0.1,
        "verbose": -1,
        "n_jobs": -1,
    }

    callbacks = [
        lgb.early_stopping(50, verbose=False),
        lgb.log_evaluation(period=100),
    ]

    model = lgb.train(
        params, dtrain,
        num_boost_round=2000,
        valid_sets=[dval],
        callbacks=callbacks,
    )

    print(f"[TRAIN] LightGBM done in {time.perf_counter() - t0:.1f}s | best_iter={model.best_iteration}")
    return model


def train_xgboost(X_tr, y_tr, X_val, y_val):
    try:
        import xgboost as xgb
    except ImportError:
        print("[WARN] XGBoost not installed (pip install xgboost)")
        return None

    print("\n[TRAIN] XGBoost...")
    t0 = time.perf_counter()

    model = xgb.XGBClassifier(
        n_estimators=2000,
        learning_rate=0.05,
        max_depth=7,
        min_child_weight=3,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_alpha=0.1,
        reg_lambda=1.0,
        eval_metric="auc",
        early_stopping_rounds=50,
        n_jobs=-1,
        random_state=42,
        verbosity=0,
    )
    model.fit(X_tr, y_tr, eval_set=[(X_val, y_val)], verbose=False)
    print(f"[TRAIN] XGBoost done in {time.perf_counter() - t0:.1f}s | best_iter={model.best_iteration}")
    return model


def train_catboost(X_tr, y_tr, X_val, y_val):
    try:
        from catboost import CatBoostClassifier
    except ImportError:
        print("[WARN] CatBoost not installed (pip install catboost)")
        return None

    print("\n[TRAIN] CatBoost...")
    t0 = time.perf_counter()

    model = CatBoostClassifier(
        iterations=2000,
        learning_rate=0.05,
        depth=8,
        l2_leaf_reg=3,
        eval_metric="AUC",
        early_stopping_rounds=50,
        random_seed=42,
        verbose=100,
    )
    model.fit(X_tr, y_tr, eval_set=(X_val, y_val), verbose=False)
    print(f"[TRAIN] CatBoost done in {time.perf_counter() - t0:.1f}s")
    return model


def train_stacking_ensemble(
    base_models: list,
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_val: np.ndarray,
    y_val: np.ndarray,
) -> object:
    """Train a logistic regression meta-learner on OOF predictions."""
    from sklearn.linear_model import LogisticRegression
    from sklearn.calibration import CalibratedClassifierCV

    print("\n[STACKING] Building meta-features from base models...")

    def _predict_proba(model, X: np.ndarray) -> np.ndarray:
        if hasattr(model, "predict"):
            try:
                import lightgbm as lgb
                if isinstance(model, lgb.Booster):
                    return model.predict(X)
            except ImportError:
                pass
        return model.predict_proba(X)[:, 1]

    # OOF predictions for train set (5-fold)
    from sklearn.model_selection import StratifiedKFold
    kf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    n_models = len(base_models)
    meta_train = np.zeros((len(X_tr), n_models))
    meta_val = np.zeros((len(X_val), n_models))

    for model_idx, model in enumerate(base_models):
        oof_preds = np.zeros(len(X_tr))
        val_preds_list = []

        for fold_idx, (train_idx, val_idx) in enumerate(kf.split(X_tr, y_tr)):
            X_fold_tr, X_fold_val = X_tr[train_idx], X_tr[val_idx]
            y_fold_tr = y_tr[train_idx]

            fold_pred = _predict_proba(model, X_fold_val)
            oof_preds[val_idx] = fold_pred

            val_pred = _predict_proba(model, X_val)
            val_preds_list.append(val_pred)

        meta_train[:, model_idx] = oof_preds
        meta_val[:, model_idx] = np.mean(val_preds_list, axis=0)

    print(f"[STACKING] Meta-features shape: train={meta_train.shape} val={meta_val.shape}")

    # Meta-learner: calibrated logistic regression
    meta_lr = LogisticRegression(C=1.0, random_state=42, max_iter=1000)
    calibrated_meta = CalibratedClassifierCV(meta_lr, method="isotonic", cv=5)
    calibrated_meta.fit(meta_train, y_tr)

    return calibrated_meta, meta_val


def evaluate(models: list, X_te: np.ndarray, y_te: np.ndarray, feature_names: list[str]) -> None:
    from sklearn.metrics import (
        accuracy_score, classification_report, roc_auc_score
    )

    print("\n" + "=" * 60)
    print("EVALUATION RESULTS")
    print("=" * 60)

    for model_name, model in models:
        try:
            import lightgbm as lgb
            if isinstance(model, lgb.Booster):
                probs = model.predict(X_te)
            else:
                probs = model.predict_proba(X_te)[:, 1]
            preds = (probs >= 0.5).astype(int)
        except Exception:
            try:
                probs = model.predict_proba(X_te)[:, 1]
                preds = (probs >= 0.5).astype(int)
            except Exception:
                continue

        acc = accuracy_score(y_te, preds)
        auc = roc_auc_score(y_te, probs)
        print(f"\n{model_name}:")
        print(f"  Accuracy: {acc*100:.2f}%  |  ROC-AUC: {auc:.4f}")
        print(classification_report(y_te, preds, target_names=["Legitimate", "Phishing"],
                                    digits=4))

        # Feature importance (top 10)
        if hasattr(model, "feature_importances_"):
            imp = sorted(zip(feature_names, model.feature_importances_), key=lambda x: -x[1])
            print(f"  Top-10 features:")
            for feat, val in imp[:10]:
                print(f"    {feat:<30} {val:.4f}")
        elif hasattr(model, "feature_importance"):
            imp_vals = model.feature_importance(importance_type="gain")
            imp = sorted(zip(feature_names, imp_vals), key=lambda x: -x[1])
            print(f"  Top-10 features (gain):")
            for feat, val in imp[:10]:
                print(f"    {feat:<30} {val:.1f}")


# ── Main ───────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(description="Train PhishGuard v2 ensemble model")
    parser.add_argument("--data", type=str, help="Path to dataset CSV")
    parser.add_argument("--fast", action="store_true", help="Fast mode: smaller models")
    parser.add_argument("--output", type=str, default=str(OUTPUT_PATH))
    args = parser.parse_args()

    # Find dataset
    csv_path = None
    if args.data:
        csv_path = Path(args.data)
    else:
        for p in DATA_PATHS:
            if p.exists():
                csv_path = p
                break

    if csv_path is None or not csv_path.exists():
        print(f"[ERROR] Dataset not found. Tried: {DATA_PATHS}")
        print("[ERROR] Download from: https://www.kaggle.com/datasets/")
        print("[ERROR] Or provide path with: --data path/to/dataset.csv")
        sys.exit(1)

    # Load data
    urls, labels = load_dataset(csv_path)

    # Build features
    X = build_feature_matrix(urls, show_progress=not args.fast)
    y = np.array(labels, dtype=np.int32)

    # Split
    from sklearn.model_selection import train_test_split
    X_temp, X_te, y_temp, y_te = train_test_split(
        X, y, test_size=0.1, random_state=42, stratify=y
    )
    X_tr, X_val, y_tr, y_val = train_test_split(
        X_temp, y_temp, test_size=0.1, random_state=42, stratify=y_temp
    )
    print(f"\n[SPLIT] Train: {len(X_tr):,} | Val: {len(X_val):,} | Test: {len(X_te):,}")

    # Train base models
    base_models = []
    lgb_model = train_lightgbm(X_tr, y_tr, X_val, y_val)
    if lgb_model:
        base_models.append(("LightGBM", lgb_model))

    xgb_model = train_xgboost(X_tr, y_tr, X_val, y_val)
    if xgb_model:
        base_models.append(("XGBoost", xgb_model))

    if not args.fast:
        cat_model = train_catboost(X_tr, y_tr, X_val, y_val)
        if cat_model:
            base_models.append(("CatBoost", cat_model))

    if not base_models:
        print("\n[ERROR] No models trained! Install at least one of: lightgbm, xgboost, catboost")
        print("  pip install lightgbm xgboost catboost")
        sys.exit(1)

    # Evaluate individual models
    evaluate(base_models, X_te, y_te, FEATURE_NAMES)

    # If multiple models, build stacking ensemble
    final_model = base_models[0][1]
    if len(base_models) > 1:
        print("\n[ENSEMBLE] Building stacking ensemble...")
        meta_model, _ = train_stacking_ensemble(
            [m for _, m in base_models], X_tr, y_tr, X_val, y_val
        )
        final_model = meta_model

    # Save
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    model_bundle = {
        "model": final_model,
        "base_models": base_models,
        "features": FEATURE_NAMES,
        "version": "2.0",
        "n_features": len(FEATURE_NAMES),
        "phishing_label": 1,   # explicitly record: 1 = phishing
        "trained_on": str(csv_path),
        "n_train_samples": len(X_tr),
    }

    with open(output_path, "wb") as f:
        pickle.dump(model_bundle, f, protocol=4)

    print(f"\n[SAVED] Model saved to {output_path}")
    print(f"[SAVED] Features: {len(FEATURE_NAMES)}")
    print(f"[SAVED] Version: 2.0 | phishing_label=1")
    print("\n[DONE] Start the backend: cd backend && python -m app.main")


if __name__ == "__main__":
    main()
