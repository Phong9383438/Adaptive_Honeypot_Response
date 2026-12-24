"""Tests for analyst_utility.py and latency_benchmark.py."""

from __future__ import annotations

import unittest

from src.common.config import default_config
from src.m5_sandbox_eval.analyst_utility import (
    compare,
    compute_analyst_utility,
    decide_all,
    session_iocs,
    session_techniques,
)
from src.m5_sandbox_eval.lab_traffic_gen.generator import generate
from src.m5_sandbox_eval.lab_traffic_gen.transports import DryRunTransport
from src.m5_sandbox_eval.latency_benchmark import (
    benchmark_inference,
    command_prefixes,
    percentile_summary,
    summarize_e2e,
)
from tests.test_decision_engine import _build_in_memory_bundle

CFG = default_config()


def _sessions():
    events, labels = generate(DryRunTransport(CFG), cfg=CFG, sessions_per_scenario=3, seed=1)
    grouped: dict[str, list] = {}
    for ev in events:
        grouped.setdefault(ev["session"], []).append(ev)
    return grouped, labels


class LatencyTests(unittest.TestCase):
    def test_percentiles(self):
        s = percentile_summary(list(range(1, 101)), CFG)
        self.assertEqual(s["n"], 100)
        self.assertAlmostEqual(s["p50_ms"], 50.5, places=1)
        self.assertLess(s["p95_ms"], s["p99_ms"])
        with self.assertRaises(ValueError):
            percentile_summary([], CFG)

    def test_prefixes_one_per_command(self):
        sessions, _ = _sessions()
        for evs in sessions.values():
            n_cmd = sum(e["eventid"] == "cowrie.command.input" for e in evs)
            self.assertEqual(len(command_prefixes(evs)), max(1, n_cmd))

    def test_inference_benchmark_runs_all_policies(self):
        sessions, _ = _sessions()
        res = benchmark_inference(sessions, bundle=_build_in_memory_bundle(), cfg=CFG)
        for pol in ("static", "rule", "bandit"):
            t = res[pol]["total_e2e_ms"]
            self.assertGreater(t["n"], 0)
            self.assertLessEqual(t["p50_ms"], t["p99_ms"])
        self.assertEqual(res["_meta"]["n_sessions"], len(sessions))

    def test_e2e_overhead(self):
        out = summarize_e2e([10.0] * 50, [12.5] * 50, CFG)
        self.assertEqual(out["overhead_ms"]["p50_ms"], 2.5)


class AnalystUtilityTests(unittest.TestCase):
    def test_iocs_and_mitre_from_malware_session(self):
        sessions, _ = _sessions()
        evs = sessions["lab_malware_download_0000"]
        kinds = {k for k, _ in session_iocs(evs)}
        self.assertTrue({"url", "sha256", "credential", "command"} <= kinds)
        tech = session_techniques(evs)
        self.assertTrue({"T1105", "T1222.002", "T1059.004", "T1078"} <= tech)
        self.assertIn("T1110.001", session_techniques(sessions["lab_brute_force_0000"]))

    def test_workload_and_false_filter(self):
        sessions, labels = _sessions()
        decisions = decide_all(sessions, "rule", bundle=_build_in_memory_bundle())
        res = compute_analyst_utility(sessions, decisions=decisions, labels=labels)
        w = res["manual_review_workload"]
        self.assertEqual(w["n_sessions"], len(sessions))
        self.assertEqual(w["auto_filtered"] + w["needs_manual_review"], len(sessions))
        static = compute_analyst_utility(
            sessions, decisions=decide_all(sessions, "static", bundle=_build_in_memory_bundle()), labels=labels)
        self.assertEqual(static["manual_review_workload"]["auto_filtered"], 0)
        self.assertEqual(set(compare(static, res)), {
            "mean_duration_sec", "mean_valid_commands", "unique_iocs",
            "distinct_mitre_techniques", "sessions_needing_review"})

    def test_engagement_only_counts_watch_classes(self):
        sessions, labels = _sessions()
        res = compute_analyst_utility(sessions, labels=labels)
        # human_interactive + malware_delivery, 3 sessions each
        self.assertEqual(res["session_engagement"]["n_watch_sessions"], 6)
        self.assertFalse(res["manual_review_workload"]["decisions_available"])


if __name__ == "__main__":
    unittest.main()
