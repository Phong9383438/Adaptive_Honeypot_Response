"""Baseline classifiers (LR, RF, XGBoost) and inference bundle (SP2).

Provides:
  - EncodedXGBClassifier: wraps XGBClassifier with LabelEncoder and balanced
    sample weights so non-contiguous class subsets never crash XGBoost.
  - build_baseline_models(): constructs LR, RF, and XGBoost with fixed seed.
  - ClassifierBundle: packages the fitted SessionFeatureExtractor + best model
    into one .joblib artifact with sub-millisecond single-session inference.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import LabelEncoder
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from src.common.taxonomy import id_to_label
from src.m2_feature_engineering.feature_pipeline import SessionFeatureExtractor


class EncodedXGBClassifier:
    """XGBClassifier wrapper with automatic label encoding and balanced weights."""

    def __init__(
        self,
        *,
        balanced: bool = True,
        random_state: int = 42,
        n_estimators: int = 200,
        max_depth: int = 6,
        learning_rate: float = 0.1,
    ) -> None:
        self.balanced = balanced
        self.random_state = random_state
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.learning_rate = learning_rate

        self._encoder = LabelEncoder()
        self._xgb: XGBClassifier | None = None
        self.classes_: np.ndarray = np.array([], dtype=int)

    def fit(self, X: Any, y: Any) -> EncodedXGBClassifier:
        y_arr = np.asarray(y, dtype=int)
        y_enc = self._encoder.fit_transform(y_arr)
        self.classes_ = self._encoder.classes_.astype(int)

        n_classes = len(self.classes_)
        if n_classes < 2:
            raise ValueError("Training set must contain at least 2 distinct classes.")

        objective = "binary:logistic" if n_classes == 2 else "multi:softprob"
        eval_metric = "logloss" if n_classes == 2 else "mlogloss"

        xgb = XGBClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            learning_rate=self.learning_rate,
            subsample=0.8,
            colsample_bytree=0.8,
            objective=objective,
            eval_metric=eval_metric,
            tree_method="hist",
            random_state=self.random_state,
            n_jobs=-1,
        )

        sample_weight = (
            compute_sample_weight(class_weight="balanced", y=y_enc)
            if self.balanced
            else None
        )
        xgb.fit(X, y_enc, sample_weight=sample_weight)
        self._xgb = xgb
        return self

    def predict_proba(self, X: Any) -> np.ndarray:
        if self._xgb is None:
            raise RuntimeError("EncodedXGBClassifier must be fitted before predict_proba().")
        proba = np.asarray(self._xgb.predict_proba(X), dtype=np.float64)
        if proba.ndim == 1:
            proba = np.column_stack([1.0 - proba, proba])
        return proba

    def predict(self, X: Any) -> np.ndarray:
        proba = self.predict_proba(X)
        enc_idx = np.argmax(proba, axis=1)
        return self._encoder.inverse_transform(enc_idx).astype(int)

    @property
    def feature_importances_(self) -> np.ndarray:
        if self._xgb is None:
            raise RuntimeError("EncodedXGBClassifier is not fitted.")
        return np.asarray(self._xgb.feature_importances_, dtype=np.float64)


def build_baseline_models(
    *,
    balanced: bool = True,
    seed: int = 42,
    n_estimators: int = 200,
) -> dict[str, Any]:
    """Return the 3 required baseline classifiers (LR, RF, XGBoost)."""
    cw = "balanced" if balanced else None
    return {
        "logistic_regression": LogisticRegression(
            max_iter=1000,
            class_weight=cw,
            random_state=seed,
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=n_estimators,
            class_weight=cw,
            n_jobs=-1,
            random_state=seed,
        ),
        "xgboost": EncodedXGBClassifier(
            balanced=balanced,
            random_state=seed,
            n_estimators=n_estimators,
        ),
    }


class ClassifierBundle:
    """Self-contained artifact bundling feature extractor + trained classifier."""

    def __init__(
        self,
        *,
        model_name: str,
        balanced: bool,
        extractor: SessionFeatureExtractor,
        model: Any,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.model_name = model_name
        self.balanced = balanced
        self.extractor = extractor
        self.model = model
        self.metadata = metadata or {}

    @property
    def classes_(self) -> list[int]:
        return [int(c) for c in self.model.classes_]

    def predict_df(self, df: pd.DataFrame) -> np.ndarray:
        X = self.extractor.transform(df)
        return np.asarray(self.model.predict(X), dtype=int)

    def predict_proba_df(self, df: pd.DataFrame) -> tuple[np.ndarray, list[int]]:
        X = self.extractor.transform(df)
        proba = np.asarray(self.model.predict_proba(X), dtype=np.float64)
        return proba, self.classes_

    def predict_single(self, session: dict[str, Any]) -> dict[str, Any]:
        """Run feature extraction + model prediction for one session and measure latency."""
        t0 = time.perf_counter()
        vec = self.extractor.transform_single(session)
        proba = np.asarray(self.model.predict_proba(vec), dtype=np.float64)[0]
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        class_ids = self.classes_
        best_idx = int(np.argmax(proba))
        pred_id = class_ids[best_idx]
        confidence = float(proba[best_idx])

        prob_map = {
            id_to_label(cid): round(float(prob), 6)
            for cid, prob in zip(class_ids, proba)
        }
        return {
            "predicted_label_id": pred_id,
            "predicted_label": id_to_label(pred_id),
            "confidence": round(confidence, 6),
            "probabilities": prob_map,
            "inference_ms": round(elapsed_ms, 4),
            "model_name": self.model_name,
        }

    def save(self, path: str | Path) -> None:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, out)

    @staticmethod
    def load(path: str | Path) -> ClassifierBundle:
        obj = joblib.load(Path(path))
        if not isinstance(obj, ClassifierBundle):
            raise TypeError(f"Expected ClassifierBundle, got {type(obj)!r}")
        return obj
