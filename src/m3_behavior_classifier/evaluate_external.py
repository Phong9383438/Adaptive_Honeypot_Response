"""Evaluate a trained ClassifierBundle on an independent, manually reviewed sample of real sessions.

Nothing here is used for training or model selection. Labels come from a review CSV
(`session_id`, `reviewer_label_id`), not from `rule_hint_label_id`.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from src.common.taxonomy import id_to_label
from src.m3_behavior_classifier.baselines import ClassifierBundle
from src.m3_behavior_classifier.evaluate_classifier import build_confusion_matrix_df, evaluate_predictions


def evaluate_external(bundle: ClassifierBundle, sessions: pd.DataFrame, labels: pd.DataFrame, *, weights: str = "all") -> dict:
    df = sessions.merge(labels[["session_id", "reviewer_label_id"]], on="session_id", how="inner").reset_index(drop=True)
    X = bundle.extractor.transform(df)
    pred = bundle.model.predict(X)
    y = df["reviewer_label_id"].to_numpy(dtype=int)
    present = sorted(set(y.tolist()) | set(int(p) for p in pred))
    ev = evaluate_predictions(y, pred, label_ids=present)
    cm = build_confusion_matrix_df(y, pred, label_ids=present)
    return {"n": len(df), "present_classes": present, "eval": ev, "confusion": cm, "pred": pred, "df": df}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", default="artifacts/models/best_classifier.joblib")
    p.add_argument("--sessions", default="data/interim/review/kaggle_review_sample.parquet")
    p.add_argument("--labels", default="artifacts/metrics/external_kaggle/review_labels.csv")
    p.add_argument("--out-dir", default="artifacts/metrics/external_kaggle")
    a = p.parse_args()
    bundle = ClassifierBundle.load(a.model)
    labels = pd.read_csv(a.labels)
    res = evaluate_external(bundle, pd.read_parquet(a.sessions), labels)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    res["confusion"].to_csv(out / "confusion_matrix.csv")
    err = res["df"].assign(pred=res["pred"])
    err = err[err["pred"] != err["reviewer_label_id"]][["session_id", "reviewer_label_id", "pred"]]
    err.to_csv(out / "misclassified.csv", index=False)
    supported = [r for r in res["eval"]["per_class"] if r["support"] > 0]
    macro_supported = round(sum(r["f1"] for r in supported) / len(supported), 6) if supported else 0.0
    summary = {
        "model": a.model, "n": res["n"], "present_classes": [id_to_label(c) for c in res["present_classes"]],
        "macro_f1_supported_classes": macro_supported,
        "macro_f1_all_present_incl_zero_support": res["eval"]["macro_f1"], "accuracy": res["eval"]["accuracy"],
        "per_class": res["eval"]["per_class"],
        "note": "Independent test: real Kaggle Cowrie sessions, signature-diverse sample, labels by manual review "
                "(see review_labels.csv). Not used in training. Sample is NOT class-representative of the Internet.",
    }
    (out / "external_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("n", "macro_f1_supported_classes", "accuracy")}))
    print(res["confusion"].to_string())


if __name__ == "__main__":
    main()
