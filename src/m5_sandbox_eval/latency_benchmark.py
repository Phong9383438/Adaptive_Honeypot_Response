"""Response-latency benchmark (SP3/SP4): p50 / p95 / p99.

Two parts, kept separate because they are measured differently:

1. **Inference latency** (runs now, offline): for every command of every session in a Cowrie
   log, rebuild the session-so-far and call ``DecisionEngine`` (parse + classify + policy).
2. **End-to-end SSH latency** (needs the t15-lab VM): per-command client round-trip times for
   static vs adaptive Cowrie are measured in the lab and passed in as JSON lists of ms
   (``--e2e-static`` / ``--e2e-adaptive``); this module only summarizes and compares them.

    python -m src.m5_sandbox_eval.latency_benchmark --log data/raw/lab_labeled/cowrie_lab.jsonl
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import numpy as np

from src.common.config import default_config
from src.m1_data_pipeline.cowrie_parser import iter_cowrie_events
from src.m5_sandbox_eval.cowrie_bridge.decision_engine import DecisionEngine, resolve_model_path
from src.m3_behavior_classifier.baselines import ClassifierBundle

PROJECT_ROOT = Path(__file__).resolve().parents[2]
INFERENCE_FIELDS = ("parse_ms", "classifier_ms", "policy_ms", "total_e2e_ms")
WARMUP_CALLS = 20


def percentile_summary(samples: list[float], cfg: dict[str, Any] | None = None) -> dict[str, float]:
    """n / mean / p50 / p95 / p99 (percentiles come from evaluation.latency_percentiles)."""
    cfg = cfg or default_config()
    if not samples:
        raise ValueError("No latency samples to summarize.")
    arr = np.asarray(samples, dtype=float)
    out: dict[str, float] = {"n": int(arr.size), "mean_ms": round(float(arr.mean()), 4)}
    for q in cfg["evaluation"]["latency_percentiles"]:
        out[f"p{int(q)}_ms"] = round(float(np.percentile(arr, q)), 4)
    return out


def command_prefixes(events: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Session-so-far snapshots, one per command (or one full snapshot if no commands)."""
    cmd_idx = [i for i, ev in enumerate(events) if ev.get("eventid") == "cowrie.command.input"]
    if not cmd_idx:
        return [events]
    return [events[: i + 1] for i in cmd_idx]


def load_sessions(log_path: str | Path) -> dict[str, list[dict[str, Any]]]:
    events_iter, _ = iter_cowrie_events(log_path)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for ev in events_iter:
        sid = str(ev.get("session", "") or "").strip()
        if sid:
            grouped.setdefault(sid, []).append(ev)
    return grouped


def benchmark_inference(
    sessions: dict[str, list[dict[str, Any]]],
    *,
    policies: tuple[str, ...] = ("static", "rule", "bandit"),
    model_path: str | Path | None = None,
    bundle: ClassifierBundle | None = None,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = cfg or default_config()
    bundle = bundle or ClassifierBundle.load(resolve_model_path(model_path))
    snapshots = [(sid, snap) for sid, evs in sessions.items() for snap in command_prefixes(evs)]
    result: dict[str, Any] = {}
    for name in policies:
        engine = DecisionEngine(bundle=bundle, policy_name=name, cfg=cfg)
        for sid, snap in snapshots[:WARMUP_CALLS]:
            engine.decide_from_events(sid, snap)
        cols: dict[str, list[float]] = {f: [] for f in INFERENCE_FIELDS}
        for sid, snap in snapshots:
            d = engine.decide_from_events(sid, snap)
            for f in INFERENCE_FIELDS:
                cols[f].append(float(d[f]))
        result[name] = {f: percentile_summary(v, cfg) for f, v in cols.items()}
    result["_meta"] = {
        "n_sessions": len(sessions),
        "n_decisions_per_policy": len(snapshots),
        "model_mode": bundle.metadata.get("mode", "UNKNOWN"),
    }
    return result


def summarize_e2e(static_ms: list[float], adaptive_ms: list[float], cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compare measured SSH response times (ms) of static vs adaptive Cowrie."""
    s, a = percentile_summary(static_ms, cfg), percentile_summary(adaptive_ms, cfg)
    overhead = {k: round(a[k] - s[k], 4) for k in s if k.endswith("_ms")}
    return {"static": s, "adaptive": a, "overhead_ms": overhead}


def _load_ms_list(path: str | Path) -> list[float]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list) or not all(isinstance(x, (int, float)) for x in data):
        raise ValueError(f"{path} must be a JSON list of numbers (ms).")
    return [float(x) for x in data]


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Latency benchmark: offline inference + optional SSH e2e summary.")
    p.add_argument("--log", required=True, help="Cowrie JSON/JSONL log to replay for inference latency.")
    p.add_argument("--model", default=None)
    p.add_argument("--policies", nargs="+", default=["static", "rule", "bandit"], choices=["static", "rule", "bandit"])
    p.add_argument("--e2e-static", default=None, help="JSON list of SSH response times (ms), static Cowrie.")
    p.add_argument("--e2e-adaptive", default=None, help="JSON list of SSH response times (ms), adaptive Cowrie.")
    p.add_argument("--out-dir", default=str(PROJECT_ROOT / "artifacts" / "metrics"))
    return p


def main(argv: list[str] | None = None) -> None:
    args = _build_cli().parse_args(argv)
    if bool(args.e2e_static) != bool(args.e2e_adaptive):
        raise SystemExit("Pass both --e2e-static and --e2e-adaptive, or neither.")
    cfg = default_config()
    report: dict[str, Any] = {
        "inference": benchmark_inference(load_sessions(args.log), policies=tuple(args.policies), model_path=args.model, cfg=cfg)
    }
    if args.e2e_static:
        report["ssh_e2e"] = summarize_e2e(_load_ms_list(args.e2e_static), _load_ms_list(args.e2e_adaptive), cfg)
    else:
        report["ssh_e2e"] = "NOT_MEASURED: needs t15-lab VM (static vs adaptive Cowrie)"
    dev = "DEV" in str(report["inference"]["_meta"]["model_mode"]).upper()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / ("latency_benchmark_dev.json" if dev else "latency_benchmark.json")
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    for name in args.policies:
        t = report["inference"][name]["total_e2e_ms"]
        print(f"{name:7s} parse+classify+policy  p50={t['p50_ms']} p95={t['p95_ms']} p99={t['p99_ms']} ms (n={t['n']})")
    print(f"-> {path}" + ("  [DEV model: not for the report]" if dev else ""))


if __name__ == "__main__":
    main()
