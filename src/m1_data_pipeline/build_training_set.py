"""Assemble the labeled training table from independent-ground-truth sources.

Sources (never `rule_hint_label_id`, which would be circular):
  * lab sessions joined with the traffic generator's labels (classes 0-4)
  * Honey for the Agent sessions (class 5, llm_agent)

Two deliberate choices, both reported in the model card / report:
  * Lab sessions all come from the one host-only client IP, so grouping by IP
    would put every lab session in a single split. Each lab session gets its own
    pseudo group (`lab:<session_id>`); the generator's sessions are independent
    connections, but they share one scripted generator (optimistic estimate).
  * Honey for the Agent has ~16k sessions vs 40 per lab class. llm_agent is
    capped (random, seeded) so one class does not dominate train/val/test.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd


def build_training_set(lab_parquet, honey_parquet, output, *, llm_cap: int = 400, seed: int = 42) -> pd.DataFrame:
    lab_paths = [lab_parquet] if isinstance(lab_parquet, (str, Path)) else list(lab_parquet)
    lab = pd.concat([pd.read_parquet(p) for p in lab_paths], ignore_index=True)
    lab = lab[lab["label_id"].notna()].copy()
    lab["src_ip_hash"] = "lab:" + lab["session_id"].astype(str)

    honey = pd.read_parquet(honey_parquet)
    honey = honey[honey["label_id"].notna()].copy()
    if len(honey) > llm_cap:
        honey = honey.sample(n=llm_cap, random_state=seed)

    df = pd.concat([lab, honey], ignore_index=True)
    df["label_id"] = df["label_id"].astype("Int8")
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(output, index=False)
    return df


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--lab", nargs="+", default=["data/interim/sessions_parquet/lab_labeled.parquet"],
                   help="One or more labeled lab parquets (e.g. run01_static + run03_mirai).")
    p.add_argument("--honey", default="data/interim/sessions_parquet/honey_agent.parquet")
    p.add_argument("-o", "--output", default="data/interim/sessions_parquet/train_labeled.parquet")
    p.add_argument("--llm-cap", type=int, default=400)
    p.add_argument("--seed", type=int, default=42)
    a = p.parse_args()
    df = build_training_set(a.lab, a.honey, a.output, llm_cap=a.llm_cap, seed=a.seed)
    print(len(df), df["label_id"].value_counts().sort_index().to_dict(), "->", a.output)


if __name__ == "__main__":
    main()
