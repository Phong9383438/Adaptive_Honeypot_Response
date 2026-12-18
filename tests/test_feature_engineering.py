"""Unit tests for Module 2 Feature Engineering (Step 3 - SP1b)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import sparse

from src.m1_data_pipeline.cowrie_parser import parse_sessions
from src.m1_data_pipeline.splitter import save_splits
from src.m2_feature_engineering.behavior_flags import (
    BEHAVIOR_FLAG_NAMES,
    extract_behavior_flags_single,
)
from src.m2_feature_engineering.command_tfidf import (
    CommandTfidfExtractor,
    normalize_command_sequence,
)
from src.m2_feature_engineering.feature_pipeline import (
    FORBIDDEN_FEATURE_TOKENS,
    SessionFeatureExtractor,
    build_and_save_features,
)
from src.m2_feature_engineering.session_stats import (
    SESSION_STAT_NAMES,
    extract_session_stats_single,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample_cowrie.jsonl"


class TestFeatureEngineering(unittest.TestCase):
    def test_command_normalization_handles_compound_shell_lines(self) -> None:
        cmds = [
            "cd /tmp && /usr/bin/wget <URL> || curl -O <URL>",
            "FOO=1 sudo -u root apt-get install -y python3",
            "chmod +x dropper.sh; ./dropper.sh | sh",
            "/ip cloud print; w",
        ]
        normalized = normalize_command_sequence(cmds)
        self.assertEqual(
            normalized,
            "cd wget curl sudo apt-get chmod exec_local sh /ip w",
        )
        # Quoted pipes/regexes must not split into fake command names like 3d or 2d
        quoted = "lspci | grep -i 'vga\\|3d\\|2d'; awk -F: '{print $2}'"
        self.assertEqual(normalize_command_sequence([quoted]), "lspci grep awk")
        self.assertEqual(normalize_command_sequence([]), "")
        self.assertEqual(normalize_command_sequence(None), "")

    def test_behavior_flags_precision(self) -> None:
        # Sanitized 'curl http://ifconfig.me' -> 'curl <URL>' must NOT trigger download flag
        benign = extract_behavior_flags_single(
            {"commands": ["curl <URL>", "uname -a", "cat /etc/group"], "protocol": "ssh"}
        )[0]
        flag_map = dict(zip(BEHAVIOR_FLAG_NAMES, benign))
        self.assertEqual(flag_map["has_download_cmd"], 0.0)
        self.assertEqual(flag_map["has_recon_cmd"], 1.0)
        self.assertEqual(flag_map["has_sensitive_access"], 1.0)
        self.assertEqual(flag_map["is_telnet"], 0.0)

        malicious = extract_behavior_flags_single(
            {
                "commands": [
                    "wget <URL>",
                    "chmod +x bot.sh && ./bot.sh",
                    "cat /etc/passwd",
                    "rm -rf /var/log/* && history -c",
                ],
                "protocol": "telnet",
            }
        )[0]
        m_map = dict(zip(BEHAVIOR_FLAG_NAMES, malicious))
        self.assertEqual(m_map["has_download_cmd"], 1.0)
        self.assertEqual(m_map["has_chmod_or_exec"], 1.0)
        self.assertEqual(m_map["has_sensitive_access"], 1.0)
        self.assertEqual(m_map["has_persistence_or_cleanup"], 1.0)
        self.assertEqual(m_map["has_interactive_nav"], 1.0)
        self.assertEqual(m_map["is_telnet"], 1.0)

    def test_session_stats_no_nans_and_first_cmd_delay_indicator(self) -> None:
        empty_row = extract_session_stats_single(
            {"duration_sec": float("nan"), "first_cmd_delay_sec": None, "command_iats": []}
        )
        self.assertEqual(empty_row.shape, (1, 20))
        self.assertTrue(np.isfinite(empty_row).all())
        stat_map = dict(zip(SESSION_STAT_NAMES, empty_row[0]))
        self.assertEqual(stat_map["first_cmd_delay_sec"], 0.0)
        self.assertEqual(stat_map["has_first_cmd_delay"], 0.0)

        instant_bot = extract_session_stats_single(
            {"duration_sec": 1.0, "first_cmd_delay_sec": 0.0, "command_iats": [0.1, 0.1]}
        )
        bot_map = dict(zip(SESSION_STAT_NAMES, instant_bot[0]))
        self.assertEqual(bot_map["first_cmd_delay_sec"], 0.0)
        self.assertEqual(bot_map["has_first_cmd_delay"], 1.0)

        # Live sandbox parity: post-command TCP idle timeout (1.5s vs 300s) must not skew active_duration_sec
        live_session = {
            "duration_sec": 1.5,
            "command_count": 3,
            "first_cmd_delay_sec": 0.5,
            "command_iats": [0.4, 0.6],
        }
        closed_idle_session = {**live_session, "duration_sec": 300.0}
        np.testing.assert_allclose(
            extract_session_stats_single(live_session),
            extract_session_stats_single(closed_idle_session),
            rtol=0,
            atol=1e-12,
        )

    def test_zero_ip_or_label_leakage_and_single_matches_batch(self) -> None:
        df = parse_sessions(FIXTURE_PATH, source_dataset="sample", salt="test-salt")
        ext = SessionFeatureExtractor(max_tfidf_features=50, min_df=1)
        mat = ext.fit_transform(df)

        self.assertTrue(sparse.isspmatrix_csr(mat))
        self.assertEqual(mat.shape[0], len(df))
        self.assertTrue(np.isfinite(mat.toarray()).all())

        # Verify no forbidden columns appear in feature names
        fnames = set(ext.get_feature_names())
        self.assertFalse(fnames & FORBIDDEN_FEATURE_TOKENS)

        # Mathematical invariance test: mutating src_ip_hash, session_id, and labels
        # must NOT alter a single bit of the resulting feature matrix
        mutated = df.copy()
        mutated["src_ip_hash"] = "completely_different_attacker_hash"
        mutated["session_id"] = [f"other:{i}" for i in range(len(df))]
        mutated["rule_hint_label_id"] = 5
        mutated["label_id"] = 5
        mat_mutated = ext.transform(mutated)
        np.testing.assert_allclose(mat.toarray(), mat_mutated.toarray(), rtol=0, atol=1e-12)

        # Single-session inference must match batch transform row-for-row (including numpy arrays from Parquet)
        for idx, row in df.iterrows():
            row_dict = row.to_dict()
            row_dict["commands"] = np.asarray(row_dict["commands"], dtype=object)
            row_dict["command_iats"] = np.asarray(row_dict["command_iats"], dtype=float)
            single_vec = ext.transform_single(row_dict)
            np.testing.assert_allclose(
                single_vec.toarray()[0],
                mat[idx].toarray()[0],
                rtol=1e-9,
                atol=1e-9,
            )

    def test_empty_command_corpus_and_unseen_test_tokens(self) -> None:
        tfidf = CommandTfidfExtractor()
        tfidf.fit([[], []])
        self.assertEqual(tfidf.transform([["unseen_cmd"]]).shape, (1, 0))

        df = parse_sessions(FIXTURE_PATH, source_dataset="sample", salt="test-salt")
        ext = SessionFeatureExtractor(max_tfidf_features=30, min_df=1).fit(df.iloc[:3])
        unseen_row = df.iloc[4].to_dict()
        unseen_row["commands"] = ["brand_new_tool --flag /tmp/secret"]
        vec = ext.transform_single(unseen_row)
        self.assertEqual(vec.shape, (1, len(ext.get_feature_names())))
        self.assertTrue(np.isfinite(vec.toarray()).all())

    def test_build_and_save_features_strictly_fits_on_train_split(self) -> None:
        df = parse_sessions(FIXTURE_PATH, source_dataset="sample", salt="test-salt")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pq_path = tmp_dir / "sessions.parquet"
            df.to_parquet(pq_path, index=False)

            # Put s005_malware (which uniquely contains 'wget' and 'chmod') ONLY in test split
            ids = df["session_id"].tolist()
            splits = {
                "train": ids[:3],
                "val": [ids[3]],
                "test": [ids[4]],
            }
            splits_path = tmp_dir / "splits.json"
            save_splits(splits, splits_path)

            out_dir = tmp_dir / "features"
            info = build_and_save_features(
                pq_path, out_dir, splits_path=splits_path, max_tfidf_features=50, min_df=1
            )
            self.assertEqual(info["shapes"]["train"][0], 3)
            self.assertEqual(info["shapes"]["val"][0], 1)
            self.assertEqual(info["shapes"]["test"][0], 1)

            # Confirm 'wget' from test split did NOT leak into TF-IDF vocabulary!
            fdict = json.loads((out_dir / "feature_dictionary.json").read_text(encoding="utf-8"))
            vocab_names = {entry["name"] for entry in fdict["features"]}
            self.assertNotIn("tfidf__wget", vocab_names)

            loaded_ext = SessionFeatureExtractor.load(out_dir / "feature_extractor.joblib")
            self.assertEqual(len(loaded_ext.get_feature_names()), fdict["total_features"])


if __name__ == "__main__":
    unittest.main()
