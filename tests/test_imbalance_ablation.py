"""Unit tests for Module 3 class-imbalance ablation (SP2 - Member B)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import sparse

from src.common.taxonomy import BehaviorClass
from src.m3_behavior_classifier.imbalance_ablation import (
    random_oversample_train,
    run_imbalance_ablation,
    sparse_smote_train,
)


def _make_imbalanced_sessions() -> pd.DataFrame:
    """Create a realistic multi-group imbalanced 6-class dataset (llm_agent is rare)."""
    rng = np.random.default_rng(77)
    # Deliberately imbalanced counts across classes (majority=35, rare llm_agent=8)
    group_counts = {
        int(BehaviorClass.RECON_SCAN): 35,
        int(BehaviorClass.BRUTE_FORCE): 30,
        int(BehaviorClass.MALWARE_DELIVERY): 14,
        int(BehaviorClass.AUTOMATED_BOT): 18,
        int(BehaviorClass.HUMAN_INTERACTIVE): 10,
        int(BehaviorClass.LLM_AGENT): 8,
    }
    patterns = {
        0: ([], [], 0, 0, 0, 0.5),
        1: ([], [], 0, 5, 0, 4.0),
        2: (["cd /tmp && wget <URL>", "chmod +x a.sh && ./a.sh"], [0.3], 0, 0, 1, 3.0),
        3: (["sh", "shell", "enable", "system"], [0.05, 0.05, 0.05], 2, 0, 0, 0.8),
        4: (["ls -la", "cd /etc", "ca passwd", "cat /etc/passwd"], [3.2, 1.4, 5.1], 1, 0, 0, 15.0),
        5: (["uname -a", "ip addr", "ifconfig", "ss -tulnp"], [1.5, 1.6, 1.5], 0, 0, 0, 8.0),
    }

    rows = []
    idx = 0
    for cid, n_groups in group_counts.items():
        cmds, iats, f_cmd, l_fail, f_trans, dur = patterns[cid]
        for g in range(n_groups):
            jitter = float(rng.uniform(0.85, 1.15))
            rows.append(
                {
                    "session_id": f"imb:s_{idx:04d}",
                    "raw_session_id": f"s_{idx:04d}",
                    "source_dataset": "unit_imbalance",
                    "protocol": "ssh",
                    "src_ip_hash": f"imbhash_c{cid}_g{g:03d}",
                    "start_time": pd.Timestamp("2026-11-01T10:00:00Z"),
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
                    "rule_hint_label_id": cid if cid != 5 else 3,
                    "label_id": cid,
                }
            )
            idx += 1

    df = pd.DataFrame(rows)
    df["start_time"] = pd.to_datetime(df["start_time"], utc=True)
    df["label_id"] = df["label_id"].astype("Int8")
    return df


class TestImbalanceAblation(unittest.TestCase):
    def test_random_oversample_and_sparse_smote_balance_train_only(self) -> None:
        rng = np.random.default_rng(42)
        X = sparse.csr_matrix(rng.normal(size=(26, 6)))
        # Include singleton minority class (label 5 has only 1 sample) to verify safe fallback
        y = np.array([0] * 20 + [2] * 5 + [5] * 1)

        X_ro, y_ro = random_oversample_train(X, y, seed=42)
        self.assertTrue(sparse.issparse(X_ro))
        classes_ro, counts_ro = np.unique(y_ro, return_counts=True)
        self.assertEqual(classes_ro.tolist(), [0, 2, 5])
        self.assertEqual(counts_ro.tolist(), [20, 20, 20])

        X_sm, y_sm = sparse_smote_train(X, y, k_neighbors=3, seed=42)
        self.assertTrue(sparse.issparse(X_sm))
        classes_sm, counts_sm = np.unique(y_sm, return_counts=True)
        self.assertEqual(classes_sm.tolist(), [0, 2, 5])
        self.assertEqual(counts_sm.tolist(), [20, 20, 20])

        # Reproducibility with same seed
        X_sm2, y_sm2 = sparse_smote_train(X, y, k_neighbors=3, seed=42)
        self.assertTrue(np.array_equal(y_sm, y_sm2))
        self.assertAlmostEqual(float(np.abs((X_sm - X_sm2).data).sum()), 0.0, places=9)

    def test_rejects_unlabeled_data_even_when_rule_hint_exists(self) -> None:
        df = _make_imbalanced_sessions()
        df["label_id"] = pd.Series([pd.NA] * len(df), dtype="Int8")
        with tempfile.TemporaryDirectory() as tmp:
            pq = Path(tmp) / "unlabeled.parquet"
            df.to_parquet(pq, index=False)
            with self.assertRaises(ValueError):
                run_imbalance_ablation(pq, metrics_dir=Path(tmp) / "m", n_estimators=20)

    def test_full_ablation_zero_leakage_val_test_untouched(self) -> None:
        df = _make_imbalanced_sessions()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pq = tmp_dir / "labeled.parquet"
            df.to_parquet(pq, index=False)

            metrics_dir = tmp_dir / "metrics"
            splits_path = tmp_dir / "splits.json"

            out = run_imbalance_ablation(
                pq,
                metrics_dir=metrics_dir,
                save_splits_path=splits_path,
                n_estimators=25,
                min_df=1,
                seed=42,
            )

            summary_df = out["summary_df"]
            # 3 models x 4 strategies = 12 runs
            self.assertEqual(len(summary_df), 12)
            self.assertTrue((metrics_dir / "imbalance_ablation.csv").exists())
            self.assertTrue((metrics_dir / "imbalance_ablation.json").exists())
            self.assertTrue(splits_path.exists())

            payload = json.loads((metrics_dir / "imbalance_ablation.json").read_text(encoding="utf-8"))
            orig_train_n = payload["split_sizes"]["train"]
            orig_val_n = payload["split_sizes"]["val"]
            orig_test_n = payload["split_sizes"]["test"]

            # Critical leakage check: val and test counts NEVER change across any strategy
            self.assertTrue((summary_df["val_samples"] == orig_val_n).all())
            self.assertTrue((summary_df["test_samples"] == orig_test_n).all())
            self.assertTrue((summary_df["train_samples_before"] == orig_train_n).all())

            # Unweighted & class_weighted keep original train size; oversamplers expand train ONLY
            for strat in ("unweighted", "class_weighted"):
                sub = summary_df[summary_df["strategy"] == strat]
                self.assertTrue((sub["train_samples_after"] == orig_train_n).all())

            for strat in ("random_oversample", "sparse_smote"):
                sub = summary_df[summary_df["strategy"] == strat]
                self.assertTrue((sub["train_samples_after"] > orig_train_n).all())

            # Rare class llm_agent should be present across splits and reported
            self.assertTrue(payload["rare_class_check"]["llm_agent_in_train"])
            self.assertTrue(payload["rare_class_check"]["llm_agent_in_val"])
            self.assertTrue(payload["rare_class_check"]["llm_agent_in_test"])
            self.assertTrue(summary_df["llm_agent_f1"].notna().all())
            self.assertGreater(summary_df["test_macro_f1"].max(), 0.7)


if __name__ == "__main__":
    unittest.main()
