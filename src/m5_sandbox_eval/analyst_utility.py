"""Analyst Utility: the 4 metrics of docs/analyst_utility_spec.md, computed from Cowrie logs.

    session_engagement       duration + valid commands of sessions worth watching
    unique_iocs              URLs, file hashes, credential pairs, distinctive commands
    mitre_coverage           distinct ATT&CK techniques seen (rule-based command mapping)
    manual_review_workload   sessions an analyst still has to look at after auto-filtering

A *condition* is one honeypot run (e.g. static Cowrie, adaptive Cowrie). Engagement / IoC /
MITRE come from what the log recorded, so they only differ between conditions when the two
runs are real, separate Cowrie runs. Workload comes from the policy's decisions.

    python -m src.m5_sandbox_eval.analyst_utility --static-log A.jsonl --adaptive-log B.jsonl \
        --labels data/raw/lab_labeled/session_labels.json --policy rule
"""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from src.common.config import default_config
from src.common.taxonomy import ID_TO_LABEL
from src.m5_sandbox_eval.latency_benchmark import load_sessions

PROJECT_ROOT = Path(__file__).resolve().parents[2]

WATCH_CLASSES = {"human_interactive", "llm_agent", "malware_delivery"}  # worth keeping engaged
NOISE_CLASSES = {"recon_scan", "brute_force", "automated_bot"}          # safe to filter early
TRIVIAL_CMD = re.compile(r"^\s*(ls|cd|pwd|whoami|id|exit|clear|uname(\s+-[a-z]+)?|echo)\b", re.I)
URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s'\";|&<>]+", re.I)

# (technique id, regex over a command line). Deliberately small and documented, not exhaustive.
MITRE_RULES: list[tuple[str, re.Pattern[str]]] = [(t, re.compile(p, re.I)) for t, p in [
    ("T1082", r"\b(uname|lscpu|hostname|free|df|/proc/(cpuinfo|version)|/etc/os-release)\b"),
    ("T1083", r"^\s*(ls|find|locate)\b"),
    ("T1033", r"^\s*(whoami|id|w|who)\b"),
    ("T1057", r"^\s*(ps|top|htop)\b"),
    ("T1016", r"\b(ifconfig|ip\s+(a|addr|route)|netstat|ss)\b"),
    ("T1105", r"\b(wget|curl|tftp|ftpget)\b"),
    ("T1222.002", r"\bchmod\b"),
    ("T1059.004", r"^\s*(\./|sh\s|bash\s|/bin/(ba)?sh)"),
    ("T1053.003", r"\bcrontab\b|/etc/cron"),
    ("T1003.008", r"/etc/(passwd|shadow)"),
    ("T1552.004", r"\.ssh/|id_rsa"),
    ("T1070.003", r"\bhistory\s+-c\b|unset\s+HISTFILE"),
    ("T1070.004", r"\brm\s+-[a-z]*f"),
]]


def _cmds(events: list[dict[str, Any]]) -> list[str]:
    return [str(e.get("input", "")).strip() for e in events
            if e.get("eventid") == "cowrie.command.input" and str(e.get("input", "")).strip()]


def _duration(events: list[dict[str, Any]]) -> float:
    for e in reversed(events):
        if e.get("eventid") == "cowrie.session.closed" and e.get("duration") is not None:
            return float(e["duration"])
    ts = []
    for e in events:
        try:
            ts.append(datetime.fromisoformat(str(e["timestamp"]).replace("Z", "+00:00")))
        except (KeyError, ValueError):
            pass
    return (max(ts) - min(ts)).total_seconds() if len(ts) > 1 else 0.0


def session_iocs(events: list[dict[str, Any]]) -> set[tuple[str, str]]:
    iocs: set[tuple[str, str]] = set()
    for e in events:
        eid = e.get("eventid")
        if eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            if e.get("url"):
                iocs.add(("url", str(e["url"])))
            if e.get("shasum"):
                iocs.add(("sha256", str(e["shasum"])))
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
            iocs.add(("credential", f"{e.get('username', '')}:{e.get('password', '')}"))
    for c in _cmds(events):
        iocs.update(("url", u) for u in URL_RE.findall(c))
        if not TRIVIAL_CMD.match(c):
            iocs.add(("command", c))
    return iocs


def session_techniques(events: list[dict[str, Any]]) -> set[str]:
    tech: set[str] = set()
    failed = sum(1 for e in events if e.get("eventid") == "cowrie.login.failed")
    if failed >= 3:
        tech.add("T1110.001")
    if any(e.get("eventid") == "cowrie.login.success" for e in events):
        tech.add("T1078")
    for c in _cmds(events):
        tech.update(t for t, rx in MITRE_RULES if rx.search(c))
    return tech


def compute_analyst_utility(
    sessions: dict[str, list[dict[str, Any]]],
    *,
    decisions: dict[str, dict[str, Any]] | None = None,
    labels: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Metrics for one condition. ``decisions``: session -> DecisionEngine output (for workload);
    ``labels``: session -> true class name (else the predicted class is used)."""
    decisions = decisions or {}
    labels = labels or {}

    def klass(sid: str) -> str | None:
        return labels.get(sid) or (decisions.get(sid) or {}).get("predicted_label")

    watch = [sid for sid in sessions if klass(sid) in WATCH_CLASSES]
    n_cmds = {sid: len(_cmds(evs)) for sid, evs in sessions.items()}
    engagement = {
        "n_watch_sessions": len(watch),
        "mean_duration_sec": round(sum(_duration(sessions[s]) for s in watch) / len(watch), 3) if watch else 0.0,
        "mean_valid_commands": round(sum(n_cmds[s] for s in watch) / len(watch), 3) if watch else 0.0,
        "total_valid_commands_all": sum(n_cmds.values()),
    }

    all_iocs: set[tuple[str, str]] = set()
    per_session = []
    for evs in sessions.values():
        s = session_iocs(evs)
        per_session.append(len(s))
        all_iocs |= s
    by_type: dict[str, int] = {}
    for kind, _ in all_iocs:
        by_type[kind] = by_type.get(kind, 0) + 1
    iocs = {"unique_total": len(all_iocs), "by_type": by_type,
            "mean_per_session": round(sum(per_session) / len(per_session), 3) if per_session else 0.0}

    techs = [session_techniques(evs) for evs in sessions.values()]
    union = sorted(set().union(*techs)) if techs else []
    mitre = {"distinct_techniques": len(union), "techniques": union,
             "mean_per_session": round(sum(len(t) for t in techs) / len(techs), 3) if techs else 0.0}

    n = len(sessions)
    filtered = [s for s in sessions if (decisions.get(s) or {}).get("action") == "early_terminate"]
    wrong = [s for s in filtered if klass(s) in WATCH_CLASSES]
    workload = {
        "n_sessions": n,
        "auto_filtered": len(filtered),
        "needs_manual_review": n - len(filtered),
        "review_ratio": round((n - len(filtered)) / n, 4) if n else 0.0,
        "wrongly_filtered_watch_sessions": len(wrong),
        "decisions_available": bool(decisions),
    }
    return {"session_engagement": engagement, "unique_iocs": iocs,
            "mitre_coverage": mitre, "manual_review_workload": workload}


def decide_all(sessions: dict[str, list[dict[str, Any]]], policy: str, model: str | None = None, bundle: Any = None) -> dict[str, dict[str, Any]]:
    from src.m5_sandbox_eval.cowrie_bridge.decision_engine import DecisionEngine
    engine = DecisionEngine(policy_name=policy, model_path=model, bundle=bundle)
    return {sid: engine.decide_from_events(sid, evs) for sid, evs in sessions.items()}


def compare(static: dict[str, Any], adaptive: dict[str, Any]) -> dict[str, Any]:
    pairs = {
        "mean_duration_sec": ("session_engagement", "mean_duration_sec"),
        "mean_valid_commands": ("session_engagement", "mean_valid_commands"),
        "unique_iocs": ("unique_iocs", "unique_total"),
        "distinct_mitre_techniques": ("mitre_coverage", "distinct_techniques"),
        "sessions_needing_review": ("manual_review_workload", "needs_manual_review"),
    }
    return {k: {"static": static[a][b], "adaptive": adaptive[a][b],
                "delta": round(adaptive[a][b] - static[a][b], 4)} for k, (a, b) in pairs.items()}


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Compute the 4 Analyst Utility metrics for static vs adaptive runs.")
    p.add_argument("--static-log", required=True)
    p.add_argument("--adaptive-log", required=True)
    p.add_argument("--labels", default=None, help="session_labels.json (true classes); optional.")
    p.add_argument("--policy", default="rule", choices=["rule", "bandit"], help="Adaptive policy.")
    p.add_argument("--model", default=None)
    p.add_argument("--out-dir", default=str(PROJECT_ROOT / "artifacts" / "metrics"))
    return p


def main(argv: list[str] | None = None) -> None:
    args = _build_cli().parse_args(argv)
    labels = json.loads(Path(args.labels).read_text(encoding="utf-8")) if args.labels else None
    static_s, adaptive_s = load_sessions(args.static_log), load_sessions(args.adaptive_log)
    res_static = compute_analyst_utility(static_s, decisions=decide_all(static_s, "static", args.model), labels=labels)
    res_adapt = compute_analyst_utility(adaptive_s, decisions=decide_all(adaptive_s, args.policy, args.model), labels=labels)
    report = {
        "static": res_static, "adaptive": res_adapt, "comparison": compare(res_static, res_adapt),
        "note": ("If both logs are the same file (offline replay), only the workload metric can differ: "
                 "engagement/IoC/MITRE need two separate real Cowrie runs."
                 if Path(args.static_log).resolve() == Path(args.adaptive_log).resolve() else
                 "Two separate runs compared."),
    }
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "analyst_utility.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report["comparison"], indent=2))
    print(f"-> {path}\n{report['note']}")


if __name__ == "__main__":
    main()
