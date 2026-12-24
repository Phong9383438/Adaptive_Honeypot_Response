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
