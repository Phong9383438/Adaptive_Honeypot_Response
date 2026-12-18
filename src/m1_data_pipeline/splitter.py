"""Group-aware, class-stratified train/val/test split (SP1).

Sessions from the same source (src_ip_hash) always land in the same split,
while StratifiedGroupKFold preserves class proportions across train/val/test
when labels are available.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold


def group_split(
    df: pd.DataFrame,
    *,
    group_col: str = "src_ip_hash",
    id_col: str = "session_id",
    label_col: str | None = "label_id",
    ratios: tuple[float, float, float] = (0.7, 0.15, 0.15),
    seed: int = 42,
) -> dict[str, list[str]]:
    """Return {'train': [...], 'val': [...], 'test': [...]} lists of session IDs.

    Uses StratifiedGroupKFold when label_col is present and non-null with >=2
    classes and >=7 distinct groups; falls back to GroupShuffleSplit otherwise.
    """
    if abs(sum(ratios) - 1.0) > 1e-6:
        raise ValueError("ratios must sum to 1.0")
    if df[id_col].duplicated().any():
        raise ValueError(f"{id_col} must be unique")

    df = df.reset_index(drop=True)
    groups = df[group_col]
    n_unique_groups = int(groups.nunique())

    use_stratified = (
        label_col is not None
        and label_col in df.columns
        and bool(df[label_col].notna().all())
        and int(df[label_col].nunique()) >= 2
        and n_unique_groups >= 7
    )

    if use_stratified:
        # 7 folds -> 5 folds train (~71.4%), 1 fold val (~14.3%), 1 fold test (~14.3%)
        y = df[label_col].astype(int).to_numpy()
        sgkf = StratifiedGroupKFold(n_splits=7, shuffle=True, random_state=seed)
        folds = [test_idx for _, test_idx in sgkf.split(df, y, groups)]
        val_idx = folds[0]
        test_idx = folds[1]
        train_idx = np.concatenate(folds[2:])
        return {
            "train": df.iloc[train_idx][id_col].tolist(),
            "val": df.iloc[val_idx][id_col].tolist(),
            "test": df.iloc[test_idx][id_col].tolist(),
        }

    first = GroupShuffleSplit(n_splits=1, train_size=ratios[0], random_state=seed)
    train_idx, rest_idx = next(first.split(df, groups=groups))

    rest = df.iloc[rest_idx]
    second = GroupShuffleSplit(
        n_splits=1, test_size=ratios[2] / (ratios[1] + ratios[2]), random_state=seed
    )
    val_rel, test_rel = next(second.split(rest, groups=rest[group_col]))

    return {
        "train": df.iloc[train_idx][id_col].tolist(),
        "val": rest.iloc[val_rel][id_col].tolist(),
        "test": rest.iloc[test_rel][id_col].tolist(),
    }


def split_report(
    df: pd.DataFrame,
    splits: dict[str, list[str]],
    label_col: str = "label_id",
    id_col: str = "session_id",
) -> pd.DataFrame:
    """Class counts per split. Check this: rare classes (e.g. llm_agent) may be missing."""
    indexed = df.set_index(id_col)
    rows = {
        name: indexed.loc[ids, label_col].value_counts(dropna=False).sort_index()
        for name, ids in splits.items()
    }
    return pd.DataFrame(rows).fillna(0).astype(int)


def save_splits(splits: dict[str, list[str]], out_path: str | Path, seed: int = 42) -> None:
    """Save the fixed split so every teammate uses the same session IDs."""
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"seed": seed, **splits}, indent=2), encoding="utf-8")


def load_splits(path: str | Path) -> dict[str, list[str]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k: data[k] for k in ("train", "val", "test")}
