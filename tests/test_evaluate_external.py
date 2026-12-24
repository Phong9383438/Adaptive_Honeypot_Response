import pandas as pd

from src.m1_data_pipeline.sample_for_review import sample_for_review


def test_sample_for_review_is_signature_diverse_and_deterministic():
    rows = []
    for i in range(200):
        rows.append({"session_id": f"s{i}", "rule_hint_label_id": 0, "commands": ["a"] if i < 190 else [f"c{i}"],
                     "login_failed_count": 0, "login_success_count": 1})
    df = pd.DataFrame(rows)
    a = sample_for_review(df, per_class=10, n_uniform=5, seed=1)
    b = sample_for_review(df, per_class=10, n_uniform=5, seed=1)
    assert a["session_id"].tolist() == b["session_id"].tolist()
    hint = a[a["stratum"] == "hint0"]
    assert len(hint) == 10
    assert hint["commands"].map(tuple).nunique() >= 5  # rare signatures are not drowned by the 190 copies


def test_build_training_set_accepts_several_lab_files(tmp_path):
    from src.m1_data_pipeline.build_training_set import build_training_set

    def frame(prefix, n, label):
        return pd.DataFrame({"session_id": [f"{prefix}{i}" for i in range(n)], "src_ip_hash": "same", "label_id": label})

    a, b, h = tmp_path / "a.parquet", tmp_path / "b.parquet", tmp_path / "h.parquet"
    frame("a", 4, 1).to_parquet(a)
    frame("b", 3, 3).to_parquet(b)
    frame("h", 20, 5).to_parquet(h)
    df = build_training_set([a, b], h, tmp_path / "o.parquet", llm_cap=5)
    assert df[df["label_id"] != 5]["src_ip_hash"].nunique() == 4 + 3 and len(df) == 12
