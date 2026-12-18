"""Unit tests for Module 3 Behavior Classifier (Step 4 - SP2)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from src.m3_behavior_classifier.baselines import (
    ClassifierBundle,
    EncodedXGBClassifier,
    build_baseline_models,
)
from src.m3_behavior_classifier.evaluate_classifier import (
    build_confusion_matrix_df,
    evaluate_predictions,
    extract_feature_importance,
)
from src.m3_behavior_classifier.train_pipeline import run_training_pipeline


def _make_synthetic_sessions(n_groups_per_class: int = 10) -> pd.DataFrame:
    """Create a multi-group 6-class session table with distinct behavioral patterns."""
    rng = np.random.default_rng(123)
    patterns = {
        0: ([], [], 0, 0, 0, 0.5),
        1: ([], [], 0, 5, 0, 4.0),
        2: (["cd /tmp && wget <URL>", "chmod +x a.sh && ./a.sh"], [0.3], 0, 0, 1, 3.0),
        3: (["sh", "shell", "enable", "system"], [0.05, 0.05, 0.05], 2, 0, 0, 0.8),
        4: (["ls -la", "cd /etc", "ca passwd", "cat /etc/passwd"], [3.2, 1.4, 5.1], 1, 0, 0, 15.0),
        5: (["uname -a", "ip addr", "ifconfig", "ss -tulnp"], [1.5, 1.6, 1.5], 1, 0, 0, 8.0),
    }

    rows = []
    idx = 0
    for cid, (cmds, iats, f_cmd, l_fail, f_trans, dur) in patterns.items():
        for g in range(n_groups_per_class):
            jitter = float(rng.uniform(0.9, 1.1))
            rows.append(
                {
                    "session_id": f"syn:s_{idx:04d}",
                    "raw_session_id": f"s_{idx:04d}",
                    "source_dataset": "synthetic_unit",
                    "protocol": "ssh",
                    "src_ip_hash": f"iphash_c{cid}_g{g:03d}",
                    "start_time": pd.Timestamp("2026-10-25T10:00:00Z"),
                    "duration_sec": round(dur * jitter, 3),
                    "event_count": len(cmds) + 3,
                    "login_attempts": max(1, l_fail),
                    "login_success_count": 0 if cid == 1 else 1,
                    "login_failed_count": l_fail,
                    "unique_usernames": 1 if l_fail == 0 else 2,
                    "unique_passwords": max(1, l_fail),
                    "unique_creds_count": max(1, l_fail),
                    "commands": list(cmds),
                    "command_count": len(cmds),
                    "failed_command_count": f_cmd,
                    "command_iats": [round(x * jitter, 3) for x in iats],
                    "first_cmd_delay_sec": 1.0 if cmds else None,
                    "file_transfer_count": f_trans,
                    "download_urls": ["http://example.org/a.sh"] if f_trans else [],
                    "download_shasums": ["abcd1234"] if f_trans else [],
                    "rule_hint_label_id": cid,
                    "label_id": cid,
                }
            )
            idx += 1

    df = pd.DataFrame(rows)
    df["start_time"] = pd.to_datetime(df["start_time"], utc=True)
    df["label_id"] = df["label_id"].astype("Int8")
    return df


class TestBehaviorClassifier(unittest.TestCase):
    def test_encoded_xgboost_handles_non_contiguous_classes(self) -> None:
        rng = np.random.default_rng(7)
        X = rng.normal(size=(45, 8))
        # Intentionally skip classes 1, 3, 4 -> only [0, 2, 5]
        y = np.array([0] * 15 + [2] * 15 + [5] * 15)

        clf = EncodedXGBClassifier(balanced=True, n_estimators=20, random_state=7)
        clf.fit(X, y)

        self.assertEqual(clf.classes_.tolist(), [0, 2, 5])
        preds = clf.predict(X)
        self.assertTrue(set(preds.tolist()).issubset({0, 2, 5}))
        proba = clf.predict_proba(X)
        self.assertEqual(proba.shape, (45, 3))
        np.testing.assert_allclose(proba.sum(axis=1), np.ones(45), atol=1e-5)

    def test_all_three_baselines_produce_feature_importances(self) -> None:
        rng = np.random.default_rng(11)
        X = rng.normal(size=(60, 6))
        y = np.array([0] * 20 + [1] * 20 + [2] * 20)
        fnames = [f"f_{i}" for i in range(6)]

        models = build_baseline_models(balanced=True, seed=11, n_estimators=20)
        for name, clf in models.items():
            clf.fit(X, y)
            fi = extract_feature_importance(clf, fnames, top_k=5)
            self.assertEqual(len(fi), 5, msg=f"Failed importance on {name}")
            metrics = evaluate_predictions(y, clf.predict(X), label_ids=[0, 1, 2])
            self.assertGreaterEqual(metrics["macro_f1"], 0.0)

        cm_df = build_confusion_matrix_df([0, 1, 2], [0, 2, 2], label_ids=[0, 1, 2])
        self.assertEqual(cm_df.shape, (3, 3))

        # Absent rare class (support=0, pred=0) must not penalize macro-F1
        ev_missing = evaluate_predictions([0, 0, 1, 1], [0, 0, 1, 1], label_ids=[0, 1, 2])
        self.assertEqual(ev_missing["macro_f1"], 1.0)
        self.assertEqual(len(ev_missing["per_class"]), 3)
        self.assertEqual(ev_missing["per_class"][2]["support"], 0)

    def test_unlabeled_parquet_rejected_without_dev_smoke(self) -> None:
        df = _make_synthetic_sessions(n_groups_per_class=4)
        df["label_id"] = pd.Series([pd.NA] * len(df), dtype="Int8")

        with tempfile.TemporaryDirectory() as tmp:
            pq = Path(tmp) / "unlabeled.parquet"
            df.to_parquet(pq, index=False)
            with self.assertRaises(ValueError):
                run_training_pipeline(
                    pq,
                    metrics_dir=Path(tmp) / "m",
                    models_dir=Path(tmp) / "mod",
                    dev_smoke=False,
                )

    def test_full_pipeline_ablation_and_bundle_single_inference(self) -> None:
        df = _make_synthetic_sessions(n_groups_per_class=10)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pq = tmp_dir / "labeled.parquet"
            df.to_parquet(pq, index=False)

            metrics_dir = tmp_dir / "metrics"
            models_dir = tmp_dir / "models"
            splits_path = tmp_dir / "splits.json"

            out = run_training_pipeline(
                pq,
                metrics_dir=metrics_dir,
                models_dir=models_dir,
                save_splits_path=splits_path,
                n_estimators=30,
                min_df=1,
                seed=42,
            )

            # 3 models x 2 weighting configs = 6 rows in ablation table
            self.assertEqual(len(out["comparison_df"]), 6)
            self.assertTrue((metrics_dir / "model_comparison.csv").exists())
            self.assertTrue((metrics_dir / "per_class_metrics.csv").exists())
            self.assertTrue((metrics_dir / "confusion_matrix_best.csv").exists())
            self.assertTrue((metrics_dir / "feature_importance_best.csv").exists())
            self.assertTrue((metrics_dir / "misclassified_sessions_best.csv").exists())
            self.assertTrue(splits_path.exists())

            card = json.loads((models_dir / "model_card.json").read_text(encoding="utf-8"))
            self.assertEqual(card["mode"], "OFFICIAL_EVALUATION")
            self.assertGreater(card["test_macro_f1"], 0.8)

            # Verify saved ClassifierBundle single-session prediction matches batch
            bundle = ClassifierBundle.load(models_dir / "best_classifier.joblib")
            batch_preds = bundle.predict_df(df.iloc[:6])
            batch_proba, class_ids = bundle.predict_proba_df(df.iloc[:6])

            for i in range(6):
                row_dict = df.iloc[i].to_dict()
                single = bundle.predict_single(row_dict)
                self.assertEqual(single["predicted_label_id"], int(batch_preds[i]))
                self.assertGreaterEqual(single["inference_ms"], 0.0)
                col_pos = class_ids.index(single["predicted_label_id"])
                self.assertAlmostEqual(
                    single["confidence"], float(batch_proba[i, col_pos]), places=5
                )


if __name__ == "__main__":
    unittest.main()
