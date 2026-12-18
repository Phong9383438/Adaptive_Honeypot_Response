"""End-to-end training and class-weight ablation pipeline for Module 3 (SP2).

Workflow:
  1. Load labeled session Parquet file(s) (or build an explicit --dev-smoke sample).
  2. Split train/val/test by src_ip_hash using GroupShuffleSplit (zero IP overlap).
  3. Fit SessionFeatureExtractor STRICTLY on train.
  4. Train LR, RF, and XGBoost under both unweighted and balanced class-weight settings.
  5. Select the best model by validation macro-F1, evaluate on test, and export:
       - model_comparison.csv (full ablation table)
       - per_class_metrics.csv
       - confusion_matrix_best.csv
       - feature_importance_best.csv
       - misclassified_sessions_best.csv
       - best_classifier.joblib + model_card.json
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any, Iterable

import numpy as np
import pandas as pd

from src.common.taxonomy import BehaviorClass
from src.m1_data_pipeline.splitter import group_split, load_splits, save_splits
from src.m2_feature_engineering.feature_pipeline import SessionFeatureExtractor
from src.m3_behavior_classifier.baselines import ClassifierBundle, build_baseline_models
from src.m3_behavior_classifier.evaluate_classifier import (
    build_confusion_matrix_df,
    collect_misclassified_sessions,
    evaluate_predictions,
    extract_feature_importance,
)


def build_dev_smoke_dataset(
    parquet_path: str | Path,
    *,
    seed: int = 42,
) -> pd.DataFrame:
    """Build an imbalanced 6-class smoke-test DataFrame ONLY for dev verification.

    Preserves realistic class imbalance (~55:1 majority-to-minority ratio) so
    the unweighted vs balanced ablation is meaningfully exercised before final
    ground-truth logs arrive from teammates B & C.
    """
    rng = np.random.default_rng(seed)
    base = pd.read_parquet(parquet_path)
    df = base.copy()
    df["label_id"] = df["rule_hint_label_id"].astype("Int8")

    # Keep realistic imbalance across classes 0..3 instead of flattening to equal counts
    class_caps = {0: 1500, 1: 1200, 2: 90, 3: 180, 4: 30, 5: 30}
    sampled_parts: list[pd.DataFrame] = []
    for cid, cap in class_caps.items():
        sub = df[df["label_id"] == cid]
        if len(sub) > cap:
            sub = sub.sample(n=cap, random_state=seed + cid)
        if len(sub) > 0:
            sampled_parts.append(sub)

    # Synthesize distinct dev groups for classes lacking enough real groups (human=4, llm=5)
    synthetic_rows: list[dict[str, Any]] = []
    existing = pd.concat(sampled_parts, ignore_index=True) if sampled_parts else df.iloc[:0].copy()

    human_templates = [
        ["ls -la", "cd /etc", "cat /etc/passwd", "pwd", "whoami"],
        ["whoami", "ls", "cd /var/log", "ca syslog", "cat syslog", "exit"],
        ["pwd", "ls -l", "find / -name '*.conf'", "vi config.yaml", "clear"],
        ["id", "cd ~", "ls -a", "cat .bashrc", "ps aux", "history"],
    ]
    llm_templates = [
        ["uname -a", "ip addr", "ifconfig", "cat /etc/os-release", "ss -tulnp", "find /home -maxdepth 2"],
        ["whoami", "sudo -l", "cat /proc/version", "ls -la /opt", "grep -rn password /etc 2>/dev/null"],
        ["id", "hostname", "netstat -an", "ss -an", "ps -ef", "cat /etc/crontab"],
        ["uname -r", "lscpu", "df -h", "ls -la /var/www", "cat /etc/passwd"],
    ]

    for target_cid, templates, prefix in (
        (int(BehaviorClass.HUMAN_INTERACTIVE), human_templates, "dev_human"),
        (int(BehaviorClass.LLM_AGENT), llm_templates, "dev_llm"),
    ):
        cur_groups = existing[existing["label_id"] == target_cid]["src_ip_hash"].nunique()
        needed = max(0, 28 - cur_groups)
        for k in range(needed):
            cmds = list(templates[k % len(templates)])
            if target_cid == int(BehaviorClass.HUMAN_INTERACTIVE):
                # Irregular human pauses (0.8s .. 9.5s) and occasional typo
                iats = [round(float(v), 3) for v in rng.uniform(0.6, 9.5, size=len(cmds) - 1)]
                failed_cnt = int(rng.integers(0, 3))
                first_delay = round(float(rng.uniform(1.5, 6.0)), 3)
            else:
                # Steady LLM inference cadence (~1.2s .. 2.4s, low variance, clean syntax)
                base_lat = float(rng.uniform(1.3, 2.2))
                iats = [
                    round(max(0.4, float(rng.normal(base_lat, 0.18))), 3)
                    for _ in range(len(cmds) - 1)
                ]
                failed_cnt = int(rng.choice([0, 0, 0, 1]))
                first_delay = round(float(rng.uniform(0.8, 1.8)), 3)

            dur = round(first_delay + sum(iats) + float(rng.uniform(0.5, 2.0)), 3)
            synthetic_rows.append(
                {
                    "session_id": f"dev_smoke:{prefix}_{k:03d}",
                    "raw_session_id": f"{prefix}_{k:03d}",
                    "source_dataset": "dev_smoke_synthetic",
                    "protocol": "ssh",
                    "src_ip_hash": f"devhash_{prefix}_{k:03d}",
                    "start_time": pd.Timestamp("2026-10-25T12:00:00Z"),
                    "duration_sec": dur,
                    "event_count": len(cmds) + 3,
                    "login_attempts": 1,
                    "login_success_count": 1,
                    "login_failed_count": 0,
                    "unique_usernames": 1,
                    "unique_passwords": 1,
                    "unique_creds_count": 1,
                    "commands": cmds,
                    "command_count": len(cmds),
                    "failed_command_count": failed_cnt,
                    "command_iats": iats,
                    "first_cmd_delay_sec": first_delay,
                    "file_transfer_count": 0,
                    "download_urls": [],
                    "download_shasums": [],
                    "rule_hint_label_id": target_cid,
                    "label_id": target_cid,
                }
            )

    if synthetic_rows:
        syn_df = pd.DataFrame(synthetic_rows, columns=existing.columns)
        syn_df["start_time"] = pd.to_datetime(syn_df["start_time"], utc=True)
        syn_df["label_id"] = syn_df["label_id"].astype("Int8")
        existing = pd.concat([existing, syn_df], ignore_index=True)

    return existing.reset_index(drop=True)


def run_training_pipeline(
    input_parquets: str | Path | Iterable[str | Path],
    *,
    metrics_dir: str | Path = "artifacts/metrics",
    models_dir: str | Path = "artifacts/models",
    splits_path: str | Path | None = None,
    save_splits_path: str | Path | None = None,
    max_tfidf_features: int = 200,
    min_df: int = 2,
    n_estimators: int = 200,
    seed: int = 42,
    dev_smoke: bool = False,
) -> dict[str, Any]:
    """Train LR, RF, and XGBoost (unweighted vs balanced) and export artifacts."""
    if isinstance(input_parquets, (str, Path)):
        paths = [Path(input_parquets)]
    else:
        paths = [Path(p) for p in input_parquets]

    if dev_smoke:
        df = build_dev_smoke_dataset(paths[0], seed=seed)
    else:
        frames = [pd.read_parquet(p) for p in paths]
        df = pd.concat(frames, ignore_index=True)
        df = df[df["label_id"].notna()].reset_index(drop=True)

    if len(df) == 0:
        raise ValueError(
            "No labeled sessions found (label_id is all null). "
            "Provide labeled Parquet file(s) or pass --dev-smoke for pipeline testing."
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

    # Guardrail: verify zero group overlap across splits
    g_tr = set(train_df["src_ip_hash"])
    g_va = set(val_df["src_ip_hash"])
    g_te = set(test_df["src_ip_hash"])
    if (g_tr & g_va) or (g_tr & g_te) or (g_va & g_te):
        raise AssertionError("Data leakage detected: src_ip_hash overlaps across splits!")

    extractor = SessionFeatureExtractor(
        max_tfidf_features=max_tfidf_features,
        min_df=min_df,
    ).fit(train_df)

    X_train = extractor.transform(train_df)
    X_val = extractor.transform(val_df)
    X_test = extractor.transform(test_df)

    y_train = train_df["label_id"].to_numpy(dtype=int)
    y_val = val_df["label_id"].to_numpy(dtype=int)
    y_test = test_df["label_id"].to_numpy(dtype=int)
    all_classes = sorted(df["label_id"].unique().tolist())

    comparison_rows: list[dict[str, Any]] = []
    per_class_rows: list[dict[str, Any]] = []

    best_key: tuple[float, float] = (-1.0, -1.0)
    best_record: dict[str, Any] | None = None

    # Ablation across unweighted (False) vs class-weighted (True)
    for balanced_flag in (False, True):
        weight_tag = "balanced" if balanced_flag else "unweighted"
        models = build_baseline_models(
            balanced=balanced_flag,
            seed=seed,
            n_estimators=n_estimators,
        )
        for model_name, clf in models.items():
            t0 = time.perf_counter()
            clf.fit(X_train, y_train)
            train_sec = time.perf_counter() - t0

            val_pred = clf.predict(X_val)
            test_pred = clf.predict(X_test)
            test_proba = clf.predict_proba(X_test)

            val_eval = evaluate_predictions(y_val, val_pred, label_ids=all_classes)
            test_eval = evaluate_predictions(y_test, test_pred, label_ids=all_classes)

            comparison_rows.append(
                {
                    "model": model_name,
                    "class_weighting": weight_tag,
                    "val_macro_f1": val_eval["macro_f1"],
                    "test_macro_f1": test_eval["macro_f1"],
                    "test_weighted_f1": test_eval["weighted_f1"],
                    "test_accuracy": test_eval["accuracy"],
                    "train_time_sec": round(train_sec, 4),
                    "n_features": X_train.shape[1],
                }
            )

            for pc in test_eval["per_class"]:
                per_class_rows.append(
                    {
                        "model": model_name,
                        "class_weighting": weight_tag,
                        **pc,
                    }
                )

            # Prefer balanced models on ties, rank primarily by val_macro_f1
            cand_key = (val_eval["macro_f1"], 1.0 if balanced_flag else 0.0)
            if cand_key > best_key:
                best_key = cand_key
                best_record = {
                    "model_name": model_name,
                    "balanced": balanced_flag,
                    "model": clf,
                    "val_eval": val_eval,
                    "test_eval": test_eval,
                    "test_pred": test_pred,
                    "test_proba": test_proba,
                }

    assert best_record is not None
    suffix = "_dev" if dev_smoke else ""
    m_dir = Path(metrics_dir)
    mod_dir = Path(models_dir)
    m_dir.mkdir(parents=True, exist_ok=True)
    mod_dir.mkdir(parents=True, exist_ok=True)

    comp_df = pd.DataFrame(comparison_rows).sort_values(
        by=["val_macro_f1", "test_macro_f1"], ascending=False
    )
    comp_df.to_csv(m_dir / f"model_comparison{suffix}.csv", index=False)
    pd.DataFrame(per_class_rows).to_csv(m_dir / f"per_class_metrics{suffix}.csv", index=False)

    cm_df = build_confusion_matrix_df(
        y_test, best_record["test_pred"], label_ids=all_classes
    )
    cm_df.to_csv(m_dir / f"confusion_matrix_best{suffix}.csv")

    fi_df = extract_feature_importance(
        best_record["model"], extractor.get_feature_names(), X_ref=X_train, top_k=30
    )
    fi_df.to_csv(m_dir / f"feature_importance_best{suffix}.csv", index=False)

    err_df = collect_misclassified_sessions(
        test_df,
        y_test,
        best_record["test_pred"],
        best_record["test_proba"],
        best_record["model"].classes_,
    )
    err_df.to_csv(m_dir / f"misclassified_sessions_best{suffix}.csv", index=False)

    card = {
        "mode": "DEV_SMOKE_ONLY_DO_NOT_REPORT_AS_FINAL" if dev_smoke else "OFFICIAL_EVALUATION",
        "best_model": best_record["model_name"],
        "class_weighting": "balanced" if best_record["balanced"] else "unweighted",
        "seed": seed,
        "split_sizes": {"train": len(train_df), "val": len(val_df), "test": len(test_df)},
        "n_features": int(X_train.shape[1]),
        "classes": all_classes,
        "val_macro_f1": best_record["val_eval"]["macro_f1"],
        "test_macro_f1": best_record["test_eval"]["macro_f1"],
        "test_weighted_f1": best_record["test_eval"]["weighted_f1"],
        "test_per_class": best_record["test_eval"]["per_class"],
    }

    bundle = ClassifierBundle(
        model_name=best_record["model_name"],
        balanced=best_record["balanced"],
        extractor=extractor,
        model=best_record["model"],
        metadata=card,
    )
    bundle_path = mod_dir / f"best_classifier{suffix}.joblib"
    bundle.save(bundle_path)
    (mod_dir / f"model_card{suffix}.json").write_text(
        json.dumps(card, indent=2), encoding="utf-8"
    )

    return {
        "card": card,
        "comparison_df": comp_df,
        "bundle_path": str(bundle_path),
    }


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Train LR, RF, and XGBoost behavior classifiers with class-weight ablation."
    )
    parser.add_argument("-i", "--input", nargs="+", required=True, help="Input Parquet file(s).")
    parser.add_argument("--splits", default=None, help="Existing splits.json path.")
    parser.add_argument("--save-splits", default=None, help="Optional path to save splits.json.")
    parser.add_argument("--metrics-dir", default="artifacts/metrics", help="Metrics output folder.")
    parser.add_argument("--models-dir", default="artifacts/models", help="Models output folder.")
    parser.add_argument("--seed", type=int, default=42, help="Random seed.")
    parser.add_argument(
        "--dev-smoke",
        action="store_true",
        help="Run a clearly tagged _dev smoke test when final ground-truth labels are not ready.",
    )
    return parser


if __name__ == "__main__":
    args = _build_cli().parse_args()
    out = run_training_pipeline(
        args.input,
        metrics_dir=args.metrics_dir,
        models_dir=args.models_dir,
        splits_path=args.splits,
        save_splits_path=args.save_splits,
        seed=args.seed,
        dev_smoke=args.dev_smoke,
    )
    print(out["comparison_df"].to_string(index=False))
    print(
        f"\nBest model: {out['card']['best_model']} ({out['card']['class_weighting']}) "
        f"| val macro-F1={out['card']['val_macro_f1']} | test macro-F1={out['card']['test_macro_f1']} "
        f"-> {out['bundle_path']}"
    )
