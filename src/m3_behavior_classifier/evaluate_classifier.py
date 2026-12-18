"""Evaluation metrics, confusion matrix, feature importance, and error analysis (SP2)."""

from __future__ import annotations

from typing import Any, Sequence

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)

from src.common.taxonomy import id_to_label


def evaluate_predictions(
    y_true: Sequence[int] | np.ndarray,
    y_pred: Sequence[int] | np.ndarray,
    *,
    label_ids: Sequence[int] | None = None,
) -> dict[str, Any]:
    """Compute macro-F1, weighted-F1, accuracy, and per-class P/R/F1/support."""
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)

    active_classes = sorted(set(yt.tolist()) | set(yp.tolist()))
    if label_ids is None:
        classes = active_classes
    else:
        classes = [int(c) for c in label_ids]

    # Average macro/weighted F1 strictly over classes actually present or predicted
    # so an absent rare class (support=0, pred=0) does not inject a fake 0.0 into macro-F1.
    eval_labels = active_classes if active_classes else classes
    macro_f1 = float(f1_score(yt, yp, labels=eval_labels, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(yt, yp, labels=eval_labels, average="weighted", zero_division=0))
    acc = float(accuracy_score(yt, yp))

    prec, rec, f1s, sup = precision_recall_fscore_support(
        yt, yp, labels=classes, average=None, zero_division=0
    )

    per_class: list[dict[str, Any]] = []
    for cid, p_v, r_v, f_v, s_v in zip(classes, prec, rec, f1s, sup):
        per_class.append(
            {
                "label_id": int(cid),
                "label_name": id_to_label(int(cid)),
                "precision": round(float(p_v), 6),
                "recall": round(float(r_v), 6),
                "f1": round(float(f_v), 6),
                "support": int(s_v),
            }
        )

    return {
        "macro_f1": round(macro_f1, 6),
        "weighted_f1": round(weighted_f1, 6),
        "accuracy": round(acc, 6),
        "num_samples": int(len(yt)),
        "classes": classes,
        "per_class": per_class,
    }


def build_confusion_matrix_df(
    y_true: Sequence[int] | np.ndarray,
    y_pred: Sequence[int] | np.ndarray,
    *,
    label_ids: Sequence[int] | None = None,
) -> pd.DataFrame:
    """Return a labeled confusion matrix DataFrame (rows=true, cols=predicted)."""
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)

    if label_ids is None:
        classes = sorted(set(yt.tolist()) | set(yp.tolist()))
    else:
        classes = [int(c) for c in label_ids]

    cm = confusion_matrix(yt, yp, labels=classes)
    row_names = [f"true_{id_to_label(c)}" for c in classes]
    col_names = [f"pred_{id_to_label(c)}" for c in classes]
    return pd.DataFrame(cm, index=row_names, columns=col_names)


def _column_std(X: Any) -> np.ndarray:
    """Compute population standard deviation per column for dense or sparse X."""
    if sparse.issparse(X):
        mean = np.asarray(X.mean(axis=0)).ravel()
        mean_sq = np.asarray(X.power(2).mean(axis=0)).ravel()
        var = np.maximum(mean_sq - mean * mean, 0.0)
        return np.sqrt(var)
    arr = np.asarray(X, dtype=np.float64)
    return np.std(arr, axis=0, ddof=0)


def extract_feature_importance(
    model: Any,
    feature_names: Sequence[str],
    *,
    X_ref: Any = None,
    top_k: int = 30,
) -> pd.DataFrame:
    """Extract top-k influential features from standardized LR coefs or tree importances."""
    if hasattr(model, "feature_importances_"):
        scores = np.asarray(model.feature_importances_, dtype=np.float64)
    elif hasattr(model, "coef_"):
        coef = np.asarray(model.coef_, dtype=np.float64)
        scores = np.abs(coef[0]) if coef.ndim == 1 else np.mean(np.abs(coef), axis=0)
        if X_ref is not None and getattr(X_ref, "shape", (0,))[0] > 1:
            scores = scores * _column_std(X_ref)
    else:
        return pd.DataFrame(columns=["rank", "feature", "importance"])

    if len(scores) != len(feature_names):
        raise ValueError(
            f"Feature count mismatch: {len(scores)} scores vs {len(feature_names)} names."
        )

    order = np.argsort(scores)[::-1][:top_k]
    rows = [
        {
            "rank": rank_idx,
            "feature": feature_names[col_idx],
            "importance": round(float(scores[col_idx]), 6),
        }
        for rank_idx, col_idx in enumerate(order, start=1)
    ]
    return pd.DataFrame(rows)


def collect_misclassified_sessions(
    df: pd.DataFrame,
    y_true: Sequence[int] | np.ndarray,
    y_pred: Sequence[int] | np.ndarray,
    y_proba: np.ndarray | None = None,
    classes: Sequence[int] | None = None,
    *,
    max_rows: int = 200,
) -> pd.DataFrame:
    """Return concrete misclassified session examples for error analysis."""
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_pred, dtype=int)
    wrong_mask = yt != yp

    if not np.any(wrong_mask):
        return pd.DataFrame(
            columns=[
                "session_id",
                "true_label_id",
                "true_label",
                "pred_label_id",
                "pred_label",
                "pred_confidence",
                "command_count",
                "duration_sec",
                "login_failed_count",
                "sample_commands",
            ]
        )

    wrong_indices = np.flatnonzero(wrong_mask)[:max_rows]
    class_to_col = {int(c): idx for idx, c in enumerate(classes)} if classes is not None else {}

    records: list[dict[str, Any]] = []
    for pos in wrong_indices:
        row = df.iloc[int(pos)]
        t_id = int(yt[pos])
        p_id = int(yp[pos])
        conf = None
        if y_proba is not None and p_id in class_to_col:
            conf = round(float(y_proba[pos, class_to_col[p_id]]), 6)

        cmds = row.get("commands")
        cmd_preview = " || ".join(str(c) for c in list(cmds)[:5]) if cmds is not None else ""

        records.append(
            {
                "session_id": str(row.get("session_id", pos)),
                "true_label_id": t_id,
                "true_label": id_to_label(t_id),
                "pred_label_id": p_id,
                "pred_label": id_to_label(p_id),
                "pred_confidence": conf,
                "command_count": int(row.get("command_count", 0) or 0),
                "duration_sec": float(row.get("duration_sec", 0.0) or 0.0),
                "login_failed_count": int(row.get("login_failed_count", 0) or 0),
                "sample_commands": cmd_preview,
            }
        )
    return pd.DataFrame(records)
