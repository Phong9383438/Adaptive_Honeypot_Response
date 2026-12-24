import pandas as pd

from src.m1_data_pipeline.build_training_set import build_training_set


def _frame(prefix, n, label, ip):
    return pd.DataFrame({"session_id": [f"{prefix}{i}" for i in range(n)], "src_ip_hash": ip, "label_id": label})


def test_lab_gets_own_groups_and_llm_is_capped(tmp_path):
    lab = tmp_path / "lab.parquet"
    honey = tmp_path / "honey.parquet"
    _frame("l", 5, 1, "same").to_parquet(lab)
    _frame("h", 50, 5, "x").to_parquet(honey)
    df = build_training_set(lab, honey, tmp_path / "out.parquet", llm_cap=10, seed=1)
    assert (df["label_id"] == 5).sum() == 10
    assert df.loc[df["label_id"] == 1, "src_ip_hash"].nunique() == 5
