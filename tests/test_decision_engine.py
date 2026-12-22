"""Unit tests for the end-to-end M1 -> M4 Cowrie bridge (Step 6 - SP3)."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression

from src.common.config import default_config
from src.m1_data_pipeline.cowrie_parser import iter_cowrie_events
from src.m2_feature_engineering.feature_pipeline import SessionFeatureExtractor
from src.m3_behavior_classifier.baselines import ClassifierBundle
from src.m4_adaptive_policy.state_action_space import Action
from src.m5_sandbox_eval.cowrie_bridge.decision_engine import (
    DecisionEngine,
    run_on_log_file,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample_cowrie.jsonl"
VALID_ACTIONS = {a.value for a in Action}
REQUIRED_KEYS = {
    "session_id",
    "predicted_label_id",
    "predicted_label",
    "confidence",
    "probabilities",
    "state",
    "policy_name",
    "action",
    "action_scope",
    "classifier_ms",
    "policy_ms",
    "total_inference_ms",
    "model_name",
    "model_mode",
}


def _build_in_memory_bundle() -> ClassifierBundle:
    """Train a tiny self-contained ClassifierBundle so tests never rely on git-ignored models."""
    rows = [
        {"commands": [], "command_iats": [], "duration_sec": 1.0, "login_failed_count": 0, "login_success_count": 0, "file_transfer_count": 0, "protocol": "ssh", "label_id": 0},
        {"commands": ["uname -a"], "command_iats": [], "duration_sec": 2.0, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 0, "protocol": "ssh", "label_id": 0},
        {"commands": [], "command_iats": [], "duration_sec": 5.0, "login_failed_count": 4, "login_success_count": 0, "file_transfer_count": 0, "protocol": "ssh", "label_id": 1},
        {"commands": [], "command_iats": [], "duration_sec": 4.0, "login_failed_count": 6, "login_success_count": 0, "file_transfer_count": 0, "protocol": "ssh", "label_id": 1},
        {"commands": ["wget <URL>", "chmod +x a.sh && ./a.sh"], "command_iats": [0.4], "duration_sec": 3.0, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 1, "protocol": "ssh", "label_id": 2},
        {"commands": ["curl -O <URL>", "sh a.sh"], "command_iats": [0.3], "duration_sec": 2.5, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 1, "protocol": "ssh", "label_id": 2},
        {"commands": ["cat /proc/cpuinfo", "free -m", "history -c"], "command_iats": [0.1, 0.1], "duration_sec": 1.0, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 0, "protocol": "ssh", "label_id": 3},
        {"commands": ["sh", "shell", "enable", "system"], "command_iats": [0.05, 0.05, 0.05], "duration_sec": 0.8, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 0, "protocol": "ssh", "label_id": 3},
        {"commands": ["ls -la", "ca /etc/passwd", "cat /etc/passwd", "pwd"], "command_iats": [4.5, 3.2, 5.1], "duration_sec": 15.0, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 0, "protocol": "ssh", "label_id": 4},
        {"commands": ["cd /etc", "ls", "whoami", "exit"], "command_iats": [2.5, 4.0, 3.0], "duration_sec": 12.0, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 0, "protocol": "ssh", "label_id": 4},
        {"commands": ["uname -a", "ip addr", "ss -tulnp", "ps -ef"], "command_iats": [1.5, 1.6, 1.5], "duration_sec": 6.0, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 0, "protocol": "ssh", "label_id": 5},
        {"commands": ["id", "hostname", "netstat -an", "ls -la /opt"], "command_iats": [1.4, 1.5, 1.4], "duration_sec": 5.5, "login_failed_count": 0, "login_success_count": 1, "file_transfer_count": 0, "protocol": "ssh", "label_id": 5},
    ]
    df = pd.DataFrame(rows)
    df["command_count"] = df["commands"].apply(len)
    df["failed_command_count"] = 0
    df["first_cmd_delay_sec"] = df["command_count"].apply(lambda n: 1.0 if n > 0 else np.nan)
    df["login_attempts"] = df["login_success_count"] + df["login_failed_count"]
    df["unique_usernames"] = 1
    df["unique_passwords"] = df["login_attempts"]
    df["unique_creds_count"] = df["login_attempts"]

    extractor = SessionFeatureExtractor(max_tfidf_features=50, min_df=1).fit(df)
    X = extractor.transform(df)
    y = df["label_id"].to_numpy(dtype=int)
    model = LogisticRegression(max_iter=500, class_weight="balanced", random_state=42).fit(X, y)

    return ClassifierBundle(
        model_name="logistic_regression",
        balanced=True,
        extractor=extractor,
        model=model,
        metadata={"mode": "UNIT_TEST"},
    )


def _load_fixture_groups() -> dict[str, list[dict]]:
    events_iter, _ = iter_cowrie_events(FIXTURE_PATH)
    grouped: dict[str, list[dict]] = {}
    for ev in events_iter:
        sid = str(ev.get("session", "")).strip()
        if sid:
            grouped.setdefault(sid, []).append(ev)
    return grouped


class TestDecisionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = _build_in_memory_bundle()
        self.groups = _load_fixture_groups()

    def test_decide_from_events_all_policies(self) -> None:
        for policy_name in ("static", "rule", "bandit"):
            engine = DecisionEngine(bundle=self.bundle, policy_name=policy_name)
            for sid, events in self.groups.items():
                decision = engine.decide_from_events(sid, events)

                self.assertTrue(REQUIRED_KEYS.issubset(decision.keys()))
                self.assertIn("parse_ms", decision)
                self.assertIn("total_e2e_ms", decision)
                self.assertIn(decision["action"], VALID_ACTIONS)
                self.assertEqual(decision["action_scope"], "sandbox_session")
                self.assertGreaterEqual(decision["total_inference_ms"], 0.0)
                self.assertGreaterEqual(decision["total_e2e_ms"], decision["total_inference_ms"])
                self.assertEqual(decision["policy_name"], policy_name)

                # Result must be cleanly JSON-serializable for Cowrie integration
                roundtrip = json.loads(json.dumps(decision))
                self.assertEqual(roundtrip["action"], decision["action"])

                if policy_name == "static":
                    self.assertEqual(decision["action"], Action.STATIC_DEFAULT.value)

    def test_decide_from_session_handles_numpy_arrays(self) -> None:
        engine = DecisionEngine(bundle=self.bundle, policy_name="rule")
        session = {
            "session_id": "pq:s001",
            "protocol": "ssh",
            "duration_sec": 3.5,
            "commands": np.asarray(["wget <URL>", "chmod +x x.sh"], dtype=object),
            "command_iats": np.asarray([0.4], dtype=float),
            "first_cmd_delay_sec": 0.5,
            "failed_command_count": 0,
            "login_success_count": 1,
            "login_failed_count": 0,
            "login_attempts": 1,
            "unique_usernames": 1,
            "unique_passwords": 1,
            "unique_creds_count": 1,
            "file_transfer_count": 1,
        }
        decision = engine.decide_from_session(session)
        self.assertEqual(decision["state"]["n_commands"], 2)
        self.assertTrue(decision["state"]["file_downloaded"])
        self.assertEqual(decision["action"], Action.STATIC_DEFAULT.value)

    def test_unsafe_config_is_rejected(self) -> None:
        unsafe_cfg = copy.deepcopy(default_config())
        unsafe_cfg["safety"]["sandbox_only"] = False
        with self.assertRaises(RuntimeError):
            DecisionEngine(bundle=self.bundle, policy_name="rule", cfg=unsafe_cfg)

    def test_run_on_log_file_with_saved_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            model_path = Path(tmp) / "bundle.joblib"
            self.bundle.save(model_path)

            decisions = run_on_log_file(
                FIXTURE_PATH,
                policy_name="rule",
                model_path=model_path,
            )
            self.assertEqual(len(decisions), 5)
            for d in decisions:
                self.assertIn(d["action"], VALID_ACTIONS)
                self.assertEqual(d["action_scope"], "sandbox_session")


if __name__ == "__main__":
    unittest.main()
