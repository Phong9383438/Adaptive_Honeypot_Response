"""Draw a signature-diverse sample of real (Kaggle) Cowrie sessions for manual labeling.

The Kaggle log is extremely repetitive (e.g. 282k "recon" sessions share 27 command sequences), so a
uniform sample would be ~99% copies of a handful of bots. Per rule-hint class we round-robin over
distinct command sequences, then add a small uniform sample over the whole table to estimate how
often the hint disagrees with a reviewer. The hint is used ONLY to stratify the draw, never as a label.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd


def _sig(c) -> str:
    return "|".join(c) if c is not None else ""


def sample_for_review(df: pd.DataFrame, *, per_class: int = 30, n_uniform: int = 20, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    df = df.copy()
    df["sig"] = df["commands"].map(_sig)
    # sessions with failed logins only differ by counts, so bucket those instead of by (empty) signature
    df["sig"] = np.where(df["sig"] == "", "login_failed:" + df["login_failed_count"].clip(upper=6).astype(str)
                         + "/ok:" + df["login_success_count"].clip(upper=1).astype(str), df["sig"])
    picked: list[pd.DataFrame] = []
    for hint, g in df.groupby("rule_hint_label_id"):
        groups = {s: x.sample(frac=1.0, random_state=int(rng.integers(1 << 31))) for s, x in g.groupby("sig")}
        order = list(groups)
        rng.shuffle(order)
        rows, i = [], 0
        while len(rows) < per_class and any(len(groups[s]) > i for s in order):
            for s in order:
                if len(groups[s]) > i and len(rows) < per_class:
                    rows.append(groups[s].iloc[i])
            i += 1
        picked.append(pd.DataFrame(rows).assign(stratum=f"hint{int(hint)}"))
    base = pd.concat(picked)
    rest = df[~df["session_id"].isin(base["session_id"])]
    uni = rest.sample(n=n_uniform, random_state=seed).assign(stratum="uniform")
    return pd.concat([base, uni], ignore_index=True)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("-i", "--input", default="data/interim/sessions_parquet/cowrie_kaggle.parquet")
    p.add_argument("-o", "--output", default="data/interim/review/kaggle_review_sample.parquet")
    p.add_argument("--per-class", type=int, default=30)
    p.add_argument("--uniform", type=int, default=20)
    p.add_argument("--seed", type=int, default=42)
    a = p.parse_args()
    s = sample_for_review(pd.read_parquet(a.input), per_class=a.per_class, n_uniform=a.uniform, seed=a.seed)
    Path(a.output).parent.mkdir(parents=True, exist_ok=True)
    s.to_parquet(a.output, index=False)
    print(len(s), s["stratum"].value_counts().to_dict(), "->", a.output)


if __name__ == "__main__":
    main()
