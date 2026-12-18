"""Unified session feature extraction pipeline (SP1b).

Combines:
  1. Scaled numeric session/login statistics (20 features)
  2. Binary behavioral flags (7 features)
  3. Command sequence TF-IDF n-grams (up to max_tfidf_features)

Strictly excludes IP hashes, session IDs, raw URLs/hashes, and label hints
to prevent data leakage. Supports both batch DataFrames and single-session
dicts for real-time sandbox inference.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.preprocessing import StandardScaler

from src.m1_data_pipeline.splitter import load_splits
from src.m2_feature_engineering.behavior_flags import (
    BEHAVIOR_FLAG_DESCRIPTIONS,
    BEHAVIOR_FLAG_NAMES,
    extract_behavior_flags_df,
    extract_behavior_flags_single,
)
from src.m2_feature_engineering.command_tfidf import CommandTfidfExtractor
from src.m2_feature_engineering.session_stats import (
    SESSION_STAT_DESCRIPTIONS,
    SESSION_STAT_NAMES,
    extract_session_stats_df,
    extract_session_stats_single,
)

# Columns that must NEVER enter the feature matrix or feature dictionary
FORBIDDEN_FEATURE_TOKENS: frozenset[str] = frozenset(
    {
        "session_id",
        "raw_session_id",
        "src_ip",
        "src_ip_hash",
        "source_dataset",
        "start_time",
        "rule_hint_label_id",
        "label_id",
        "download_urls",
        "download_shasums",
    }
)


class SessionFeatureExtractor:
    """End-to-end feature extractor fit ONLY on training sessions."""

    def __init__(
        self,
        max_tfidf_features: int = 200,
        ngram_range: tuple[int, int] = (1, 2),
        min_df: int = 1,
        scale_numeric: bool = True,
    ) -> None:
        self.max_tfidf_features = max_tfidf_features
        self.ngram_range = ngram_range
        self.min_df = min_df
        self.scale_numeric = scale_numeric

        self._scaler: StandardScaler | None = None
        self._tfidf: CommandTfidfExtractor | None = None
        self._is_fitted: bool = False

    def fit(self, train_df: pd.DataFrame) -> SessionFeatureExtractor:
        """Fit numeric StandardScaler and command TF-IDF on training data only."""
        stats_mat = extract_session_stats_df(train_df)
        if self.scale_numeric:
            scaler = StandardScaler()
            if len(train_df) > 0:
                scaler.fit(stats_mat)
            self._scaler = scaler
        else:
            self._scaler = None

        tfidf = CommandTfidfExtractor(
            max_features=self.max_tfidf_features,
            ngram_range=self.ngram_range,
            min_df=self.min_df,
        )
        cmds = train_df["commands"] if "commands" in train_df.columns else []
        tfidf.fit(cmds)
        self._tfidf = tfidf
        self._is_fitted = True

        self._assert_no_forbidden_features()
        return self

    def _check_fitted(self) -> None:
        if not self._is_fitted or self._tfidf is None:
            raise RuntimeError("SessionFeatureExtractor must be fitted before transform().")

    def _assert_no_forbidden_features(self) -> None:
        for fname in self.get_feature_names():
            if fname in FORBIDDEN_FEATURE_TOKENS:
                raise AssertionError(f"Forbidden leakage column leaked into features: {fname}")

    def transform(self, df: pd.DataFrame) -> sparse.csr_matrix:
        """Transform a sessions DataFrame into an (N, D) CSR feature matrix."""
        self._check_fitted()
        assert self._tfidf is not None

        stats_mat = extract_session_stats_df(df)
        if self.scale_numeric and self._scaler is not None and len(df) > 0:
            stats_mat = self._scaler.transform(stats_mat)

        flags_mat = extract_behavior_flags_df(df)
        cmds = df["commands"] if "commands" in df.columns else [None] * len(df)
        tfidf_mat = self._tfidf.transform(cmds)

        dense_block = sparse.csr_matrix(np.hstack([stats_mat, flags_mat]), dtype=np.float64)
        return sparse.hstack([dense_block, tfidf_mat], format="csr", dtype=np.float64)

    def fit_transform(self, train_df: pd.DataFrame) -> sparse.csr_matrix:
        return self.fit(train_df).transform(train_df)

    def transform_single(self, session: dict[str, Any]) -> sparse.csr_matrix:
        """Fast single-session transform (<1 ms) for the live Cowrie sandbox bridge."""
        self._check_fitted()
        assert self._tfidf is not None

        stats_row = extract_session_stats_single(session)
        if self.scale_numeric and self._scaler is not None:
            stats_row = self._scaler.transform(stats_row)

        flags_row = extract_behavior_flags_single(session)
        tfidf_row = self._tfidf.transform_single(session.get("commands"))

        dense_row = sparse.csr_matrix(np.hstack([stats_row, flags_row]), dtype=np.float64)
        return sparse.hstack([dense_row, tfidf_row], format="csr", dtype=np.float64)

    def get_feature_names(self) -> list[str]:
        self._check_fitted()
        assert self._tfidf is not None
        return [
            *SESSION_STAT_NAMES,
            *BEHAVIOR_FLAG_NAMES,
            *self._tfidf.get_feature_names(),
        ]

    def get_feature_dictionary(self) -> list[dict[str, Any]]:
        """Build structured metadata for every column in the feature matrix."""
        self._check_fitted()
        assert self._tfidf is not None

        entries: list[dict[str, Any]] = []
        idx = 0

        for name in SESSION_STAT_NAMES:
            entries.append(
                {
                    "index": idx,
                    "name": name,
                    "group": "session_stats",
                    "scaled": self.scale_numeric,
                    "description": SESSION_STAT_DESCRIPTIONS[name],
                }
            )
            idx += 1

        for name in BEHAVIOR_FLAG_NAMES:
            entries.append(
                {
                    "index": idx,
                    "name": name,
                    "group": "behavior_flags",
                    "scaled": False,
                    "description": BEHAVIOR_FLAG_DESCRIPTIONS[name],
                }
            )
            idx += 1

        for name in self._tfidf.get_feature_names():
            ngram_token = name.removeprefix("tfidf__").replace("_", " ")
            entries.append(
                {
                    "index": idx,
                    "name": name,
                    "group": "command_tfidf",
                    "scaled": False,
                    "description": f"TF-IDF weight for normalized command n-gram '{ngram_token}'",
                }
            )
            idx += 1

        return entries

    def save(
        self,
        extractor_path: str | Path,
        dictionary_path: str | Path | None = None,
    ) -> None:
        """Persist fitted extractor (.joblib) and optional feature_dictionary.json."""
        self._check_fitted()
        ext_p = Path(extractor_path)
        ext_p.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, ext_p)

        if dictionary_path is not None:
            dict_p = Path(dictionary_path)
            dict_p.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "total_features": len(self.get_feature_names()),
                "excluded_columns": sorted(FORBIDDEN_FEATURE_TOKENS),
                "features": self.get_feature_dictionary(),
            }
            dict_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @staticmethod
    def load(extractor_path: str | Path) -> SessionFeatureExtractor:
        obj = joblib.load(Path(extractor_path))
        if not isinstance(obj, SessionFeatureExtractor):
            raise TypeError(f"Expected SessionFeatureExtractor, got {type(obj)!r}")
        return obj


def build_and_save_features(
    parquet_path: str | Path,
    output_dir: str | Path,
    *,
    splits_path: str | Path | None = None,
    max_tfidf_features: int = 200,
    min_df: int = 2,
) -> dict[str, Any]:
    """Load session Parquet, fit extractor (on train split if provided), and save outputs."""
    df = pd.read_parquet(parquet_path)
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    extractor = SessionFeatureExtractor(
        max_tfidf_features=max_tfidf_features,
        min_df=min_df,
    )

    if splits_path is not None:
        splits = load_splits(splits_path)
        indexed = df.set_index("session_id", drop=False)
        train_df = indexed.loc[splits["train"]].reset_index(drop=True)
        extractor.fit(train_df)

        shapes: dict[str, tuple[int, int]] = {}
        for split_name in ("train", "val", "test"):
            part_df = indexed.loc[splits[split_name]].reset_index(drop=True)
            mat = extractor.transform(part_df)
            sparse.save_npz(out_dir / f"X_{split_name}.npz", mat)
            shapes[split_name] = mat.shape
    else:
        mat = extractor.fit_transform(df)
        sparse.save_npz(out_dir / "features.npz", mat)
        shapes = {"all": mat.shape}

    extractor.save(
        out_dir / "feature_extractor.joblib",
        dictionary_path=out_dir / "feature_dictionary.json",
    )
    return {"shapes": shapes, "n_features": len(extractor.get_feature_names())}


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract TF-IDF, session stats, and behavioral flags from session Parquet."
    )
    parser.add_argument("-i", "--input", required=True, help="Input session Parquet path.")
    parser.add_argument(
        "-o",
        "--output-dir",
        default="data/processed/features",
        help="Output directory for feature matrix, dictionary, and fitted extractor.",
    )
    parser.add_argument(
        "--splits",
        default=None,
        help="Optional splits.json path so fitting happens strictly on train IDs.",
    )
    parser.add_argument("--max-tfidf", type=int, default=200, help="Max TF-IDF n-gram features.")
    parser.add_argument("--min-df", type=int, default=2, help="Min document frequency for TF-IDF.")
    return parser


if __name__ == "__main__":
    args = _build_cli().parse_args()
    summary = build_and_save_features(
        args.input,
        args.output_dir,
        splits_path=args.splits,
        max_tfidf_features=args.max_tfidf,
        min_df=args.min_df,
    )
    print(
        f"Saved {summary['n_features']} features -> {args.output_dir} "
        f"| matrix shapes: {summary['shapes']}"
    )
