"""Tests for the lab traffic generator (dry-run, safety gate, parser round-trip)."""

from __future__ import annotations

import copy
import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.common.config import default_config
from src.common.taxonomy import label_to_id
from src.m1_data_pipeline.cowrie_parser import parse_sessions
from src.m5_sandbox_eval.lab_traffic_gen.generator import (
    EVENTS_FILE,
    LABELS_FILE,
    generate,
    write_outputs,
)
from src.m5_sandbox_eval.lab_traffic_gen.safety import LabSafetyError, ensure_in_lab
from src.m5_sandbox_eval.lab_traffic_gen.scenarios import SCENARIOS
from src.m5_sandbox_eval.lab_traffic_gen.transports import DryRunTransport, SSHTransport

CFG = default_config()


class SafetyTests(unittest.TestCase):
    def test_lab_addresses_pass(self):
        self.assertEqual(ensure_in_lab("192.168.56.10"), "192.168.56.10")

    def test_outside_addresses_and_hostnames_refused(self):
        for bad in ("8.8.8.8", "192.168.57.1", "127.0.0.1", "example.com", ""):
            with self.assertRaises(LabSafetyError, msg=bad):
                ensure_in_lab(bad)

    def test_bad_config_is_refused(self):
        cfg = copy.deepcopy(CFG)
        cfg["lab"]["attacker_hosts"] = ["203.0.113.9"]
        with self.assertRaises(LabSafetyError):
            generate(DryRunTransport(cfg), cfg=cfg, sessions_per_scenario=1)
        cfg = copy.deepcopy(CFG)
        cfg["lab"]["honeypot_host"] = "10.0.0.5"
        with self.assertRaises(LabSafetyError):
            SSHTransport(cfg)

    def test_ssh_refuses_outside_target_before_opening_any_socket(self):
        cfg = copy.deepcopy(CFG)
        with mock.patch("socket.create_connection") as conn:
            cfg["lab"]["honeypot_host"] = "8.8.8.8"
            with self.assertRaises(LabSafetyError):
                SSHTransport(cfg)
            tr = SSHTransport(CFG)
            tr.host = "10.1.2.3"  # tampered after construction: still gated in _connect
            with self.assertRaises(LabSafetyError):
                tr.run_session(SCENARIOS["recon_scan"](random.Random(1)),
                               session_id="x", src_ip="192.168.56.101", start=None)
            conn.assert_not_called()

    def test_ssh_drops_connection_when_peer_or_source_leaves_lab(self):
        fake = mock.MagicMock()
        fake.getpeername.return_value = ("192.168.56.10", 2222)
        fake.getsockname.return_value = ("10.0.0.7", 51000)  # route left the host-only NIC
        with mock.patch("socket.create_connection", return_value=fake):
            with self.assertRaises(LabSafetyError):
                SSHTransport(CFG).run_session(SCENARIOS["recon_scan"](random.Random(1)),
                                              session_id="x", src_ip="192.168.56.101", start=None)
        fake.close.assert_called_once()


class DryRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events, cls.labels = generate(DryRunTransport(CFG), cfg=CFG, sessions_per_scenario=10, seed=7)

    def test_five_scenarios_with_taxonomy_labels(self):
        self.assertEqual(len(self.labels), 50)
        self.assertEqual(set(self.labels.values()),
                         set(CFG["lab"]["scenario_labels"].values()))
        for name in self.labels.values():
            label_to_id(name)

    def test_all_event_ips_inside_lab(self):
        for ev in self.events:
            ensure_in_lab(ev["src_ip"])

    def test_deterministic_for_same_seed(self):
        again, labels = generate(DryRunTransport(CFG), cfg=CFG, sessions_per_scenario=10, seed=7)
        self.assertEqual(again, self.events)
        self.assertEqual(labels, self.labels)

    def test_roundtrip_through_parser_matches_rule_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            ev_path, lb_path = write_outputs(self.events, self.labels, tmp)
            self.assertEqual(ev_path.name, EVENTS_FILE)
            self.assertEqual(lb_path.name, LABELS_FILE)
            labels = json.loads(lb_path.read_text(encoding="utf-8"))
            df = parse_sessions(ev_path, session_labels=labels, salt="test-salt", source_dataset="lab")
        self.assertEqual(len(df), 50)
        self.assertEqual(df["label_id"].isna().sum(), 0)
        # The heuristic parser must agree with the generator's ground truth.
        self.assertTrue((df["label_id"].astype(int) == df["rule_hint_label_id"].astype(int)).all())


if __name__ == "__main__":
    unittest.main()


class MiraiScenarioTests(unittest.TestCase):
    def test_mirai_is_opt_in_automated_bot_without_any_url(self):
        from src.m5_sandbox_eval.lab_traffic_gen.scenarios import DEFAULT_SCENARIOS

        self.assertNotIn("mirai_bot", DEFAULT_SCENARIOS)
        plan = SCENARIOS["mirai_bot"](random.Random(3))
        self.assertEqual(plan.label, "automated_bot")
        self.assertGreaterEqual(len(plan.steps), 6)
        self.assertTrue(all(s.download_url is None and "http" not in s.command for s in plan.steps))
        self.assertTrue(any("tftp" in s.command or "ping; sh" in s.command for s in plan.steps))

    def test_default_run_unchanged_and_extra_runs_only_requested(self):
        _, labels = generate(DryRunTransport(CFG), cfg=CFG, sessions_per_scenario=2, seed=7)
        self.assertFalse(any("mirai" in k for k in labels))
        _, labels = generate(DryRunTransport(CFG), cfg=CFG, sessions_per_scenario=2, seed=7, scenarios=["mirai_bot"])
        self.assertEqual(set(labels.values()), {"automated_bot"})
        self.assertEqual(len(labels), 2)
