"""Unit tests for src/m1_data_pipeline/splitter.py."""

import tempfile
import unittest
from pathlib import Path

import pandas as pd

from src.m1_data_pipeline.splitter import (
    group_split,
    load_splits,
    save_splits,
    split_report,
)


def _toy_df() -> pd.DataFrame:
    # 40 sources, 3 sessions each -> sessions of one source must stay together
    rows = []
    for g in range(40):
        for k in range(3):
            rows.append({"session_id": f"s{g}_{k}", "src_ip_hash": f"h{g}", "label_id": g % 3})
    return pd.DataFrame(rows)


class TestSplitter(unittest.TestCase):
    def test_no_group_overlap_and_full_coverage(self) -> None:
        df = _toy_df()
        splits = group_split(df, seed=42)
        by_id = df.set_index("session_id")["src_ip_hash"]

        groups = {name: set(by_id[ids]) for name, ids in splits.items()}
        self.assertFalse(groups["train"] & groups["val"])
        self.assertFalse(groups["train"] & groups["test"])
        self.assertFalse(groups["val"] & groups["test"])

        all_ids = splits["train"] + splits["val"] + splits["test"]
        self.assertEqual(sorted(all_ids), sorted(df["session_id"]))
        self.assertTrue(all(len(v) > 0 for v in splits.values()))

    def test_deterministic_with_seed_and_save_load(self) -> None:
        df = _toy_df()
        first, second = group_split(df, seed=7), group_split(df, seed=7)
        self.assertEqual(first, second)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "splits.json"
            save_splits(first, path, seed=7)
            self.assertEqual(load_splits(path), first)

    def test_report_shape_and_rare_class_stratification(self) -> None:
        # Imbalanced dataset: 70 groups of class 0, only 7 groups of rare class 5
        rows = []
        for g in range(70):
            rows.append({"session_id": f"maj_{g}", "src_ip_hash": f"hm_{g}", "label_id": 0})
        for g in range(7):
            rows.append({"session_id": f"rare_{g}", "src_ip_hash": f"hr_{g}", "label_id": 5})
        imb_df = pd.DataFrame(rows)
        report = split_report(imb_df, group_split(imb_df, seed=42))
        self.assertEqual(list(report.columns), ["train", "val", "test"])
        self.assertEqual(int(report.to_numpy().sum()), len(imb_df))
        # Rare class 5 must appear in every split thanks to StratifiedGroupKFold
        self.assertTrue((report.loc[5] >= 1).all())


if __name__ == "__main__":
    unittest.main()
