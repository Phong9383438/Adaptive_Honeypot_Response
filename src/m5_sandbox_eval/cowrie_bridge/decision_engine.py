"""End-to-end decision bridge connecting M1 -> M2 -> M3 -> M4 for Cowrie sandbox (SP3).

Exposes ``DecisionEngine``, a single entrypoint that the Cowrie sandbox (C) can
call on either raw JSON events from an active SSH session or an aggregated
session dict, returning the predicted behavior class, confidence, chosen
adaptive response action, and per-stage inference latency in milliseconds.

Run CLI demo:
    python -m src.m5_sandbox_eval.cowrie_bridge.decision_engine \
        --log tests/fixtures/sample_cowrie.jsonl --policy rule
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from src.common.config import default_config
from src.m1_data_pipeline.cowrie_parser import iter_cowrie_events, summarize_session_events
from src.m3_behavior_classifier.baselines import ClassifierBundle
from src.m4_adaptive_policy.bandit_policy import BanditPolicy
from src.m4_adaptive_policy.rule_policy import RulePolicy
from src.m4_adaptive_policy.state_action_space import (
    State,
    action_scope,
    ensure_sandbox_only,
)
from src.m4_adaptive_policy.static_policy import StaticPolicy

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OFFICIAL_MODEL = PROJECT_ROOT / "artifacts" / "models" / "best_classifier.joblib"
DEFAULT_DEV_MODEL = PROJECT_ROOT / "artifacts" / "models" / "best_classifier_dev.joblib"
DEFAULT_BANDIT_PATH = PROJECT_ROOT / "artifacts" / "models" / "bandit_policy.json"


def resolve_model_path(model_path: str | Path | None = None) -> Path:
    """Resolve classifier bundle path (explicit > official model > dev smoke model)."""
    if model_path is not None:
        p = Path(model_path)
        if not p.exists():
            raise FileNotFoundError(f"Classifier bundle not found: {p}")
        return p

    if DEFAULT_OFFICIAL_MODEL.exists():
        return DEFAULT_OFFICIAL_MODEL
    if DEFAULT_DEV_MODEL.exists():
        return DEFAULT_DEV_MODEL

    raise FileNotFoundError(
        "No trained ClassifierBundle found in artifacts/models/. "
        "Run src.m3_behavior_classifier.train_pipeline first."
    )


def build_policy(
    policy_name: str = "rule",
    *,
    cfg: dict[str, Any] | None = None,
    bandit_path: str | Path | None = None,
) -> Any:
    """Instantiate one of the M4 response policies ('static', 'rule', 'bandit')."""
    cfg = cfg or default_config()
    name = policy_name.strip().lower()

    if name == "static":
        return StaticPolicy(cfg)
    if name == "rule":
        return RulePolicy(cfg)
    if name == "bandit":
        if bandit_path is not None:
            return BanditPolicy.load(bandit_path, cfg)
        if DEFAULT_BANDIT_PATH.exists():
            return BanditPolicy.load(DEFAULT_BANDIT_PATH, cfg)
        # Train a reproducible bandit in-process if saved JSON is not present yet
        pol = BanditPolicy(cfg)
        pol.train()
        return pol

    raise ValueError(f"Unknown policy '{policy_name}'. Expected 'static', 'rule', or 'bandit'.")


class DecisionEngine:
    """Single-call bridge from Cowrie session logs to adaptive response action."""

    def __init__(
        self,
        *,
        model_path: str | Path | None = None,
        bundle: ClassifierBundle | None = None,
        policy_name: str = "rule",
        policy: Any | None = None,
        bandit_path: str | Path | None = None,
        cfg: dict[str, Any] | None = None,
    ) -> None:
        self.cfg = cfg or default_config()
        ensure_sandbox_only(self.cfg)

        if bundle is not None:
            self.bundle = bundle
            self.model_path: Path | None = None
        else:
            resolved = resolve_model_path(model_path)
            self.bundle = ClassifierBundle.load(resolved)
            self.model_path = resolved

        if policy is not None:
            self.policy = policy
        else:
            self.policy = build_policy(policy_name, cfg=self.cfg, bandit_path=bandit_path)

    def decide_from_session(self, session: dict[str, Any]) -> dict[str, Any]:
        """Classify an aggregated session dict (M2+M3) and pick a response action (M4)."""
        pred = self.bundle.predict_single(session)

        raw_cmd_count = session.get("command_count")
        if raw_cmd_count is None:
            cmds = session.get("commands")
            n_commands = len(cmds) if cmds is not None else 0
        else:
            n_commands = int(raw_cmd_count)

        file_transfers = int(
            session.get("file_transfer_count", session.get("file_download_count", 0)) or 0
        )

        state = State(
            predicted_class=pred["predicted_label_id"],
            confidence=pred["confidence"],
            n_commands=max(0, n_commands),
            file_downloaded=file_transfers > 0,
        )

        t0 = time.perf_counter()
        action = self.policy.select_action(state)
        policy_ms = (time.perf_counter() - t0) * 1000.0

        classifier_ms = float(pred["inference_ms"])
        total_inference_ms = classifier_ms + policy_ms

        return {
            "session_id": str(session.get("session_id", session.get("raw_session_id", "unknown"))),
            "predicted_label_id": int(pred["predicted_label_id"]),
            "predicted_label": pred["predicted_label"],
            "confidence": float(pred["confidence"]),
            "probabilities": pred["probabilities"],
            "state": {
                "n_commands": state.n_commands,
                "file_downloaded": state.file_downloaded,
            },
            "policy_name": getattr(self.policy, "name", type(self.policy).__name__),
            "action": action.value,
            "action_scope": action_scope(action),
            "classifier_ms": round(classifier_ms, 4),
            "policy_ms": round(policy_ms, 4),
            "total_inference_ms": round(total_inference_ms, 4),
            "model_name": pred["model_name"],
            "model_mode": self.bundle.metadata.get("mode", "UNKNOWN"),
        }

    def decide_from_events(
        self,
        raw_session_id: str,
        events: list[dict[str, Any]],
        *,
        source_dataset: str = "sandbox_cowrie",
        sensor: str = "t15-lab",
    ) -> dict[str, Any]:
        """Aggregate raw Cowrie JSON events (M1), classify (M2+M3), and pick action (M4)."""
        t0 = time.perf_counter()
        session = summarize_session_events(
            raw_session_id,
            events,
            source_dataset=source_dataset,
            sensor=sensor,
        )
        parse_ms = (time.perf_counter() - t0) * 1000.0

        decision = self.decide_from_session(session)
        decision["parse_ms"] = round(parse_ms, 4)
        decision["total_e2e_ms"] = round(parse_ms + decision["total_inference_ms"], 4)
        return decision


def run_on_log_file(
    log_path: str | Path,
    *,
    policy_name: str = "rule",
    model_path: str | Path | None = None,
    bandit_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Run DecisionEngine over every session in a Cowrie JSON/JSONL log file."""
    engine = DecisionEngine(
        model_path=model_path,
        policy_name=policy_name,
        bandit_path=bandit_path,
    )
    events_iter, _ = iter_cowrie_events(log_path)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for ev in events_iter:
        sid = str(ev.get("session", "") or "").strip()
        if sid:
            grouped.setdefault(sid, []).append(ev)

    return [engine.decide_from_events(sid, evs) for sid, evs in grouped.items()]


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run end-to-end M1->M4 DecisionEngine on a Cowrie JSON/JSONL log."
    )
    parser.add_argument("--log", required=True, help="Input Cowrie JSON/JSONL log file.")
    parser.add_argument(
        "--policy",
        default="rule",
        choices=("static", "rule", "bandit"),
        help="Response policy to use.",
    )
    parser.add_argument("--model", default=None, help="Optional path to ClassifierBundle .joblib.")
    parser.add_argument("--bandit", default=None, help="Optional path to saved bandit_policy.json.")
    return parser


if __name__ == "__main__":
    args = _build_cli().parse_args()
    decisions = run_on_log_file(
        args.log,
        policy_name=args.policy,
        model_path=args.model,
        bandit_path=args.bandit,
    )
    print(json.dumps(decisions, indent=2))
