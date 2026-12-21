"""Compare static vs rule vs bandit (+ untrained bandit) in the simulator.

Outputs (artifacts/metrics/): policy_ablation.json, policy_ablation.csv,
policy_latency.json. Evaluation uses seed+1, different from the training stream.
SIMULATOR ASSUMPTIONS APPLY: report these numbers separately from M5 sandbox data.

Run:  python -m src.m4_adaptive_policy.run_policy_ablation
"""

from __future__ import annotations

import copy
import csv
import json
import time
from pathlib import Path

import numpy as np

from src.common.config import default_config, get_seed
from src.m4_adaptive_policy.attacker_simulator import evaluate_policy
from src.m4_adaptive_policy.bandit_policy import BanditPolicy
from src.m4_adaptive_policy.rule_policy import RulePolicy
from src.m4_adaptive_policy.state_action_space import State
from src.m4_adaptive_policy.static_policy import StaticPolicy

OUT_DIR = Path(__file__).resolve().parents[2] / "artifacts" / "metrics"
MODEL_DIR = Path(__file__).resolve().parents[2] / "artifacts" / "models"


def measure_latency(policy, cfg=None, n_calls: int | None = None) -> dict[str, float]:
    """Per-decision inference latency in ms (policy part only, p50/p95/p99 from config)."""
    cfg = cfg or default_config()
    n_calls = int(n_calls or cfg["bandit"]["latency_calls"])
    rng = np.random.default_rng(get_seed(cfg))
    states = [
        State(int(rng.integers(0, 6)), float(rng.uniform(0, 1)), int(rng.integers(0, 20)), bool(rng.integers(0, 2)))
        for _ in range(256)
    ]
    times = []
    for i in range(n_calls):
        s = states[i % len(states)]
        t0 = time.perf_counter_ns()
        policy.select_action(s)
        times.append((time.perf_counter_ns() - t0) / 1e6)
    pct = cfg["evaluation"]["latency_percentiles"]
    return {f"p{p}_ms": float(np.percentile(times, p)) for p in pct}


def run(cfg=None) -> dict:
    cfg = cfg or default_config()
    seed = get_seed(cfg)
    eval_seed = seed + 1
    n_eval = int(cfg["bandit"]["eval_episodes"])
    results: list[dict] = []
    latency: dict[str, dict] = {}

    for acc in cfg["bandit"]["robustness_accuracy"]:
        c = copy.deepcopy(cfg)
        c["simulator"]["classifier_accuracy"] = float(acc)
        bandit = BanditPolicy(c, seed)
        train_info = bandit.train()
        untrained = BanditPolicy(c, seed)  # ablation: no learning -> default action
        policies = [StaticPolicy(c), RulePolicy(c), untrained, bandit]
        for p in policies:
            ev = evaluate_policy(p, n_eval, c, eval_seed)
            name = "bandit_untrained" if p is untrained else p.name
            results.append({"classifier_accuracy": acc, "policy": name, **ev["overall"]})
        if acc == cfg["simulator"]["classifier_accuracy"]:
            bandit.save(MODEL_DIR / "bandit_policy.json")
            for p, name in ((StaticPolicy(c), "static"), (RulePolicy(c), "rule"), (bandit, "bandit")):
                latency[name] = measure_latency(p, c)
            latency["train_info"] = train_info

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "policy_ablation.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    (OUT_DIR / "policy_latency.json").write_text(json.dumps(latency, indent=1), encoding="utf-8")
    with (OUT_DIR / "policy_ablation.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(results[0]))
        w.writeheader()
        w.writerows(results)
    return {"results": results, "latency": latency}


if __name__ == "__main__":
    out = run()
    print(f"{'acc':>5} {'policy':<17} {'reward':>8} {'info':>7} {'cmds':>6}")
    for r in out["results"]:
        print(f"{r['classifier_accuracy']:>5} {r['policy']:<17} {r['mean_reward']:>8.3f} {r['mean_info']:>7.3f} {r['mean_commands']:>6.2f}")
    print(json.dumps(out["latency"], indent=1))
