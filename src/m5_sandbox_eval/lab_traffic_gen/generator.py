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
from src.m5_sandbox_eval.lab_traffic_gen.scenarios import DEFAULT_SCENARIOS, SCENARIOS
from src.m5_sandbox_eval.lab_traffic_gen.transports import (
    DryRunTransport,
    SSHTransport,
    Transport,
    join_labels,
)

EVENTS_FILE = "cowrie_lab.jsonl"
INDEX_FILE = "ssh_session_index.json"      # client-side record of every real SSH session
LATENCY_FILE = "ssh_latency_ms.json"       # per-command response times (ms) -> latency_benchmark --e2e-*
LABELS_FILE = "session_labels.json"  # raw session id -> class name (feeds parse_sessions(session_labels=))
START_TIME = datetime(2026, 11, 1, 9, 0, 0, tzinfo=timezone.utc)


def generate(
    transport: Transport,
    *,
    cfg: dict[str, Any] | None = None,
    sessions_per_scenario: int | None = None,
    seed: int | None = None,
    scenarios: tuple[str, ...] | list[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    cfg = cfg or default_config()
    validate_lab_config(cfg)
    lab = cfg["lab"]
    n = int(sessions_per_scenario or lab["sessions_per_scenario"])
    rng = random.Random(get_seed(cfg) if seed is None else seed)

    events: list[dict[str, Any]] = []
    labels: dict[str, str] = {}
    clock = START_TIME
    for scenario in (scenarios or DEFAULT_SCENARIOS):
        build = SCENARIOS[scenario]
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


def write_ssh_outputs(records: list[dict[str, Any]], out_dir: str | Path) -> tuple[Path, Path]:
    """Persist the client-side SSH records and the per-command latency list."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    idx, lat = out / INDEX_FILE, out / LATENCY_FILE
    idx.write_text(json.dumps(records, indent=2), encoding="utf-8")
    ms = [c["ms"] for r in records for c in r["commands"] if c["kind"] == "shell" and c["ms"] is not None]
    lat.write_text(json.dumps(ms), encoding="utf-8")
    return idx, lat


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate labeled attack sessions for the t15-lab sandbox.")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Write synthetic Cowrie JSONL; no network.")
    mode.add_argument("--ssh", action="store_true", help="Send real SSH sessions to Cowrie in t15-lab.")
    mode.add_argument("--join", metavar="COWRIE_JSON", help="After an --ssh run: label Cowrie's own log "
                      "using the saved session index -> session_labels.json.")
    p.add_argument("--scenarios", nargs="+", default=None, choices=sorted(SCENARIOS),
                   help="Scenarios to run (default: the five original ones).")
    p.add_argument("--per-scenario", type=int, default=None)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--time-scale", type=float, default=1.0, help="--ssh: multiply think-time (0 = no waiting).")
    p.add_argument("--out", default=None, help="Output dir (default: lab.output_dir).")
    return p


def main(argv: list[str] | None = None) -> None:
    args = _build_cli().parse_args(argv)
    cfg = default_config()
    out_dir = args.out or cfg["lab"]["output_dir"]
    if args.join:
        from src.m5_sandbox_eval.latency_benchmark import load_sessions

        records = json.loads((Path(out_dir) / INDEX_FILE).read_text(encoding="utf-8"))
        events = [e for evs in load_sessions(args.join).values() for e in evs]
        labels, unmatched = join_labels(events, records)
        (Path(out_dir) / LABELS_FILE).write_text(json.dumps(labels, indent=2, sort_keys=True), encoding="utf-8")
        print(f"{len(labels)} Cowrie sessions labeled, {unmatched} client sessions unmatched -> {Path(out_dir) / LABELS_FILE}")
        return
    if args.ssh:
        transport: Transport = SSHTransport(cfg, time_scale=args.time_scale)
        generate(transport, cfg=cfg, sessions_per_scenario=args.per_scenario, seed=args.seed, scenarios=args.scenarios)
        idx, lat = write_ssh_outputs(transport.client_records, out_dir)
        print(f"{len(transport.client_records)} real SSH sessions -> {idx}\nlatency samples -> {lat}\n"
              f"Next: copy Cowrie's cowrie.json out of the VM, then run with --join <that file>.")
        return
    events, labels = generate(DryRunTransport(cfg), cfg=cfg, sessions_per_scenario=args.per_scenario, seed=args.seed, scenarios=args.scenarios)
    ev_path, lb_path = write_outputs(events, labels, out_dir)
    print(f"{len(labels)} sessions, {len(events)} events -> {ev_path} (labels: {lb_path})")


if __name__ == "__main__":
    main()
