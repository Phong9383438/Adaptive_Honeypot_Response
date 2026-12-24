"""Generate labeled lab sessions.

    python -m src.m5_sandbox_eval.lab_traffic_gen.generator --dry-run
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.common.config import default_config, get_seed
from src.common.taxonomy import label_to_id
from src.m5_sandbox_eval.lab_traffic_gen.safety import validate_lab_config
from src.m5_sandbox_eval.lab_traffic_gen.scenarios import SCENARIOS
from src.m5_sandbox_eval.lab_traffic_gen.transports import DryRunTransport, SSHTransport, Transport

EVENTS_FILE = "cowrie_lab.jsonl"
LABELS_FILE = "session_labels.json"  # raw session id -> class name (feeds parse_sessions(session_labels=))
START_TIME = datetime(2026, 11, 1, 9, 0, 0, tzinfo=timezone.utc)


def generate(
    transport: Transport,
    *,
    cfg: dict[str, Any] | None = None,
    sessions_per_scenario: int | None = None,
    seed: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    cfg = cfg or default_config()
    validate_lab_config(cfg)
    lab = cfg["lab"]
    n = int(sessions_per_scenario or lab["sessions_per_scenario"])
    rng = random.Random(get_seed(cfg) if seed is None else seed)

    events: list[dict[str, Any]] = []
    labels: dict[str, str] = {}
    clock = START_TIME
    for scenario, build in SCENARIOS.items():
        expected = lab["scenario_labels"][scenario]
        for i in range(n):
            plan = build(rng)
            if plan.label != expected:
                raise ValueError(f"Scenario {scenario} produced '{plan.label}', config expects '{expected}'.")
            sid = f"lab_{scenario}_{i:04d}"
            src_ip = rng.choice(lab["attacker_hosts"])
            events += transport.run_session(plan, session_id=sid, src_ip=src_ip, start=clock)
            labels[sid] = plan.label
            clock += timedelta(seconds=rng.uniform(20, 90))
    events.sort(key=lambda e: e["timestamp"])
    return events, labels


def write_outputs(events: list[dict[str, Any]], labels: dict[str, str], out_dir: str | Path) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    ev_path, lb_path = out / EVENTS_FILE, out / LABELS_FILE
    with ev_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
    for name in labels.values():
        label_to_id(name)  # fail loudly on a bad class name
    lb_path.write_text(json.dumps(labels, indent=2, sort_keys=True), encoding="utf-8")
    return ev_path, lb_path


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate labeled attack sessions for the t15-lab sandbox.")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Write synthetic Cowrie JSONL; no network.")
    mode.add_argument("--ssh", action="store_true", help="Send real SSH sessions to Cowrie in t15-lab (not yet implemented).")
    p.add_argument("--per-scenario", type=int, default=None)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--out", default=None, help="Output dir (default: lab.output_dir).")
    return p


def main(argv: list[str] | None = None) -> None:
    args = _build_cli().parse_args(argv)
    cfg = default_config()
    transport: Transport = DryRunTransport(cfg) if args.dry_run else SSHTransport(cfg)
    events, labels = generate(transport, cfg=cfg, sessions_per_scenario=args.per_scenario, seed=args.seed)
    ev_path, lb_path = write_outputs(events, labels, args.out or cfg["lab"]["output_dir"])
    print(f"{len(labels)} sessions, {len(events)} events -> {ev_path} (labels: {lb_path})")


if __name__ == "__main__":
    main()
