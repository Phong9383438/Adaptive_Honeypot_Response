"""Class-imbalance ablation for Module 3 Behavior Classifier (SP2 - Member B).

Compares four imbalance-handling strategies across LR, RF, and XGBoost (seed=42):
  1. unweighted        : standard training without class weights or resampling
  2. class_weighted    : class_weight='balanced' / balanced sample weights
  3. random_oversample : random minority oversampling applied STRICTLY to train
  4. sparse_smote      : sparse-safe SMOTE interpolation applied STRICTLY to train

Leakage Guardrails:
  - Uses ONLY ground-truth `label_id` (rejects all-null datasets; never uses
    `rule_hint_label_id`).
  - Splits by `src_ip_hash` (zero source overlap across train/val/test).
  - Fits `SessionFeatureExtractor` strictly on `train`.
  - Oversampling functions ONLY ever receive `(X_train, y_train)`; `val` and
    `test` matrices, labels, and sizes are never touched.

Exports:
  - artifacts/metrics/imbalance_ablation.csv
  - artifacts/metrics/imbalance_ablation.json
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.neighbors import NearestNeighbors

from src.common.taxonomy import BehaviorClass, id_to_label
from src.m1_data_pipeline.splitter import group_split, load_splits, save_splits
from src.m2_feature_engineering.feature_pipeline import SessionFeatureExtractor
from src.m3_behavior_classifier.baselines import build_baseline_models
from src.m3_behavior_classifier.evaluate_classifier import evaluate_predictions

VALID_STRATEGIES: tuple[str, ...] = (
    "unweighted",
    "class_weighted",
    "random_oversample",
    "sparse_smote",
)

LLM_CLASS_ID: int = int(BehaviorClass.LLM_AGENT)
HUMAN_CLASS_ID: int = int(BehaviorClass.HUMAN_INTERACTIVE)


def _ensure_csr(X: Any) -> sparse.csr_matrix:
    if sparse.issparse(X):
        return X.tocsr()
    return sparse.csr_matrix(np.asarray(X, dtype=np.float64))


def random_oversample_train(
    X_train: Any,
    y_train: Sequence[int] | np.ndarray,
    *,
    seed: int = 42,
    target_ratio: float = 1.0,
) -> tuple[sparse.csr_matrix, np.ndarray]:
    """Randomly oversample minority classes STRICTLY on the training split.

    Args:
        X_train: Training feature matrix (sparse or dense).
        y_train: Training integer class labels.
        seed: Random seed for reproducibility.
        target_ratio: Target minority size as a fraction of the majority class
            count (in (0, 1]; default 1.0 balances all classes to majority size).
    """
    if not (0.0 < target_ratio <= 1.0):
        raise ValueError(f"target_ratio must be in (0, 1], got {target_ratio}")

    X_csr = _ensure_csr(X_train)
    y_arr = np.asarray(y_train, dtype=int)
    if X_csr.shape[0] != len(y_arr):
        raise ValueError(f"Row mismatch: X_train has {X_csr.shape[0]}, y_train has {len(y_arr)}.")

    rng = np.random.default_rng(seed)
    classes, counts = np.unique(y_arr, return_counts=True)
    max_count = int(counts.max())
    target_cap = max(1, int(round(max_count * target_ratio)))

    selected_indices: list[np.ndarray] = []
    for cid, cnt in zip(classes, counts):
        cls_idx = np.flatnonzero(y_arr == cid)
        selected_indices.append(cls_idx)
        n_extra = max(0, target_cap - int(cnt))
        if n_extra > 0:
            extra_idx = rng.choice(cls_idx, size=n_extra, replace=True)
            selected_indices.append(extra_idx)

    all_idx = np.concatenate(selected_indices)
    rng.shuffle(all_idx)
    return X_csr[all_idx], y_arr[all_idx]


def sparse_smote_train(
    X_train: Any,
    y_train: Sequence[int] | np.ndarray,
    *,
    k_neighbors: int = 5,
    seed: int = 42,
    target_ratio: float = 1.0,
) -> tuple[sparse.csr_matrix, np.ndarray]:
    """Sparse-safe SMOTE minority oversampling applied STRICTLY to the training split.

    For each minority class with >= 2 samples, interpolates between a randomly
    chosen minority point and one of its k same-class nearest neighbors in
    feature space. Falls back to random duplication for any class with only 1
    training sample.
    """
    if not (0.0 < target_ratio <= 1.0):
        raise ValueError(f"target_ratio must be in (0, 1], got {target_ratio}")

    X_csr = _ensure_csr(X_train)
    y_arr = np.asarray(y_train, dtype=int)
    if X_csr.shape[0] != len(y_arr):
        raise ValueError(f"Row mismatch: X_train has {X_csr.shape[0]}, y_train has {len(y_arr)}.")

    rng = np.random.default_rng(seed)
    classes, counts = np.unique(y_arr, return_counts=True)
    max_count = int(counts.max())
    target_cap = max(1, int(round(max_count * target_ratio)))

    X_blocks: list[sparse.csr_matrix] = [X_csr]
    y_blocks: list[np.ndarray] = [y_arr]

    for cid, cnt in zip(classes, counts):
        n_cls = int(cnt)
        n_synth = max(0, target_cap - n_cls)
        if n_synth == 0:
            continue

        cls_idx = np.flatnonzero(y_arr == cid)
        X_cls = X_csr[cls_idx]

        if n_cls == 1:
            # Cannot interpolate with 1 point; duplicate safely
            dup_idx = np.zeros(n_synth, dtype=int)
            X_blocks.append(X_cls[dup_idx])
            y_blocks.append(np.full(n_synth, int(cid), dtype=int))
            continue

        eff_k = min(k_neighbors, n_cls - 1)
        nn = NearestNeighbors(n_neighbors=eff_k + 1, metric="euclidean")
        nn.fit(X_cls)
        neighbors = nn.kneighbors(X_cls, return_distance=False)[:, 1:]  # exclude self

        base_choices = rng.integers(0, n_cls, size=n_synth)
        nbr_offsets = rng.integers(0, eff_k, size=n_synth)
        nbr_choices = neighbors[base_choices, nbr_offsets]
        alphas = rng.uniform(0.0, 1.0, size=n_synth)

        X_base = X_cls[base_choices]
        X_nbr = X_cls[nbr_choices]
        diff = X_nbr - X_base
        # Row-wise scalar multiplication without densifying large sparse matrices
        scale_diag = sparse.diags(alphas, format="csr")
        X_synth = (X_base + scale_diag.dot(diff)).tocsr()

        X_blocks.append(X_synth)
        y_blocks.append(np.full(n_synth, int(cid), dtype=int))

    X_out = sparse.vstack(X_blocks, format="csr")
    y_out = np.concatenate(y_blocks)
    perm = rng.permutation(len(y_out))
    return X_out[perm], y_out[perm]


def _class_count_dict(y: np.ndarray) -> dict[str, int]:
    classes, counts = np.unique(y, return_counts=True)
    return {f"{int(c)}:{id_to_label(int(c))}": int(n) for c, n in zip(classes, counts)}


def _extract_class_metric(
    per_class: list[dict[str, Any]],
    target_class_id: int,
) -> dict[str, float | int | None]:
    for item in per_class:
        if int(item["label_id"]) == target_class_id:
            return {
                "precision": item["precision"],
                "recall": item["recall"],
                "f1": item["f1"],
                "support": item["support"],
            }
    return {"precision": None, "recall": None, "f1": None, "support": 0}


def run_imbalance_ablation(
    input_parquets: str | Path | Iterable[str | Path],
    *,
    metrics_dir: str | Path = "artifacts/metrics",
    splits_path: str | Path | None = None,
    save_splits_path: str | Path | None = None,
    strategies: Sequence[str] = VALID_STRATEGIES,
    target_ratio: float = 1.0,
    smote_k_neighbors: int = 5,
    max_tfidf_features: int = 200,
    min_df: int = 2,
    n_estimators: int = 200,
    seed: int = 42,
) -> dict[str, Any]:
    """Run train-only class-imbalance ablation for LR, RF, and XGBoost.

    Writes `imbalance_ablation.csv` and `imbalance_ablation.json` to `metrics_dir`.
    """
    for s in strategies:
        if s not in VALID_STRATEGIES:
            raise ValueError(f"Unknown strategy '{s}'. Expected subset of {VALID_STRATEGIES}.")

    paths = [Path(input_parquets)] if isinstance(input_parquets, (str, Path)) else [Path(p) for p in input_parquets]
    frames = [pd.read_parquet(p) for p in paths]
    df = pd.concat(frames, ignore_index=True)

    # Strict ground-truth requirement: never substitute rule_hint_label_id
    df = df[df["label_id"].notna()].reset_index(drop=True)
    if len(df) == 0:
        raise ValueError(
            "No ground-truth labeled sessions found (label_id is all null). "
            "Do NOT use rule_hint_label_id as ground truth. Provide labeled Parquet file(s) "
            "(e.g., lab_labeled.parquet + honey_agent.parquet)."
        )
    df["label_id"] = df["label_id"].astype(int)

    if splits_path is not None and Path(splits_path).exists():
        splits = load_splits(splits_path)
    else:
        splits = group_split(df, seed=seed)
        if save_splits_path is not None:
            save_splits(splits, save_splits_path, seed=seed)

    indexed = df.set_index("session_id", drop=False)
    train_df = indexed.loc[splits["train"]].reset_index(drop=True)
    val_df = indexed.loc[splits["val"]].reset_index(drop=True)
    test_df = indexed.loc[splits["test"]].reset_index(drop=True)

    # Leakage guardrail 1: zero src_ip_hash overlap across splits
    g_tr = set(train_df["src_ip_hash"])
    g_va = set(val_df["src_ip_hash"])
    g_te = set(test_df["src_ip_hash"])
    if (g_tr & g_va) or (g_tr & g_te) or (g_va & g_te):
        raise AssertionError("Data leakage detected: src_ip_hash overlaps across splits!")

    # Leakage guardrail 2: fit extractor STRICTLY on train_df
    extractor = SessionFeatureExtractor(
        max_tfidf_features=max_tfidf_features,
        min_df=min_df,
    ).fit(train_df)

    X_train_raw = extractor.transform(train_df)
    X_val = extractor.transform(val_df)
    X_test = extractor.transform(test_df)

    y_train_raw = train_df["label_id"].to_numpy(dtype=int)
    y_val = val_df["label_id"].to_numpy(dtype=int)
    y_test = test_df["label_id"].to_numpy(dtype=int)
    all_classes = sorted(df["label_id"].unique().tolist())

    # Snapshot immutable val/test digests to verify oversampling never mutates them
    val_shape_before = X_val.shape
    test_shape_before = X_test.shape
    y_val_before = y_val.copy()
    y_test_before = y_test.copy()

    summary_rows: list[dict[str, Any]] = []
    detailed_runs: list[dict[str, Any]] = []
    resampled_counts_by_strategy: dict[str, dict[str, int]] = {}

    for strategy in strategies:
        if strategy == "unweighted":
            X_tr_use, y_tr_use = X_train_raw, y_train_raw
            balanced_flag = False
        elif strategy == "class_weighted":
            X_tr_use, y_tr_use = X_train_raw, y_train_raw
            balanced_flag = True
        elif strategy == "random_oversample":
            X_tr_use, y_tr_use = random_oversample_train(
                X_train_raw, y_train_raw, seed=seed, target_ratio=target_ratio
            )
            balanced_flag = False
        elif strategy == "sparse_smote":
            X_tr_use, y_tr_use = sparse_smote_train(
                X_train_raw,
                y_train_raw,
                k_neighbors=smote_k_neighbors,
                seed=seed,
                target_ratio=target_ratio,
            )
            balanced_flag = False
        else:
            raise ValueError(f"Unsupported strategy: {strategy}")

        resampled_counts_by_strategy[strategy] = _class_count_dict(y_tr_use)

        # Verify val/test untouched
        assert X_val.shape == val_shape_before and np.array_equal(y_val, y_val_before)
        assert X_test.shape == test_shape_before and np.array_equal(y_test, y_test_before)

        models = build_baseline_models(
            balanced=balanced_flag,
            seed=seed,
            n_estimators=n_estimators,
        )
        for model_name, clf in models.items():
            t0 = time.perf_counter()
            clf.fit(X_tr_use, y_tr_use)
            train_sec = time.perf_counter() - t0

            val_pred = clf.predict(X_val)
            test_pred = clf.predict(X_test)

            val_eval = evaluate_predictions(y_val, val_pred, label_ids=all_classes)
            test_eval = evaluate_predictions(y_test, test_pred, label_ids=all_classes)

            llm_m = _extract_class_metric(test_eval["per_class"], LLM_CLASS_ID)
            human_m = _extract_class_metric(test_eval["per_class"], HUMAN_CLASS_ID)

            row = {
                "model": model_name,
                "strategy": strategy,
                "val_macro_f1": val_eval["macro_f1"],
                "test_macro_f1": test_eval["macro_f1"],
                "test_weighted_f1": test_eval["weighted_f1"],
                "test_accuracy": test_eval["accuracy"],
                "llm_agent_precision": llm_m["precision"],
                "llm_agent_recall": llm_m["recall"],
                "llm_agent_f1": llm_m["f1"],
                "llm_agent_support": llm_m["support"],
                "human_interactive_f1": human_m["f1"],
                "train_samples_before": int(len(y_train_raw)),
                "train_samples_after": int(len(y_tr_use)),
                "val_samples": int(len(y_val)),
                "test_samples": int(len(y_test)),
                "train_time_sec": round(train_sec, 4),
            }
            summary_rows.append(row)
            detailed_runs.append(
                {
                    **row,
                    "val_per_class": val_eval["per_class"],
                    "test_per_class": test_eval["per_class"],
                }
            )

    summary_df = pd.DataFrame(summary_rows).sort_values(
        by=["val_macro_f1", "test_macro_f1"], ascending=False
    ).reset_index(drop=True)

    m_dir = Path(metrics_dir)
    m_dir.mkdir(parents=True, exist_ok=True)

    csv_path = m_dir / "imbalance_ablation.csv"
    json_path = m_dir / "imbalance_ablation.json"
    summary_df.to_csv(csv_path, index=False)

    payload = {
        "seed": seed,
        "input_files": [str(p) for p in paths],
        "strategies": list(strategies),
        "target_ratio": target_ratio,
        "smote_k_neighbors": smote_k_neighbors,
        "n_features": int(X_train_raw.shape[1]),
        "classes": [
            {"label_id": int(c), "label_name": id_to_label(int(c))} for c in all_classes
        ],
        "split_sizes": {
            "train": int(len(train_df)),
            "val": int(len(val_df)),
            "test": int(len(test_df)),
        },
        "split_class_counts": {
            "train_before": _class_count_dict(y_train_raw),
            "val": _class_count_dict(y_val),
            "test": _class_count_dict(y_test),
        },
        "train_class_counts_by_strategy": resampled_counts_by_strategy,
        "rare_class_check": {
            "llm_agent_in_train": bool(LLM_CLASS_ID in set(y_train_raw.tolist())),
            "llm_agent_in_val": bool(LLM_CLASS_ID in set(y_val.tolist())),
            "llm_agent_in_test": bool(LLM_CLASS_ID in set(y_test.tolist())),
        },
        "summary": summary_df.to_dict(orient="records"),
        "detailed_runs": detailed_runs,
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return {
        "summary_df": summary_df,
        "payload": payload,
        "csv_path": str(csv_path),
        "json_path": str(json_path),
    }


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run class-imbalance ablation (unweighted vs class_weighted vs "
            "train-only oversampling) for LR, RF, and XGBoost."
        )
    )
    parser.add_argument(
        "-i",
        "--input",
        nargs="+",
        required=True,
        help="Ground-truth labeled Parquet file(s) (e.g., lab_labeled.parquet honey_agent.parquet).",
    )
    parser.add_argument(
        "--splits",
        default="data/splits/splits.json",
        help="Path to fixed splits.json (generated via group_split if missing).",
    )
    parser.add_argument(
        "--save-splits",
        default=None,
        help="Optional path to save splits.json when --splits does not yet exist.",
    )
    parser.add_argument(
        "--metrics-dir",
        default="artifacts/metrics",
        help="Directory for imbalance_ablation.csv and imbalance_ablation.json.",
    )
    parser.add_argument(
        "--strategies",
        nargs="+",
        choices=VALID_STRATEGIES,
        default=list(VALID_STRATEGIES),
        help="Imbalance strategies to benchmark.",
    )
    parser.add_argument(
        "--target-ratio",
        type=float,
        default=1.0,
        help="Oversampling target ratio relative to majority class in train (0 < r <= 1).",
    )
    parser.add_argument("--n-estimators", type=int, default=200, help="Trees for RF/XGBoost.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    return parser


if __name__ == "__main__":
    args = _build_cli().parse_args()
    out = run_imbalance_ablation(
        args.input,
        metrics_dir=args.metrics_dir,
        splits_path=args.splits,
        save_splits_path=args.save_splits,
        strategies=args.strategies,
        target_ratio=args.target_ratio,
        n_estimators=args.n_estimators,
        seed=args.seed,
    )
    print(out["summary_df"].to_string(index=False))
    print(f"\nExported -> {out['csv_path']} & {out['json_path']}")
