"""Unit tests for Cowrie JSON parser and Parquet export (Step 2 - SP1)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from src.common.taxonomy import BehaviorClass
from src.m1_data_pipeline.anonymizer import hash_ip, sanitize_command
from src.m1_data_pipeline.cowrie_parser import (
    infer_rule_label,
    iter_cowrie_events,
    parse_sessions,
)
from src.m1_data_pipeline.schema import SESSION_COLUMNS

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample_cowrie.jsonl"
SALT = "unit-test-salt"


def _parse(**kwargs) -> pd.DataFrame:
    return parse_sessions(FIXTURE_PATH, source_dataset="sample", salt=SALT, **kwargs)


class TestCowrieParser(unittest.TestCase):
    def test_corrupted_line_skipped_and_reported(self) -> None:
        events_iter, stats = iter_cowrie_events(FIXTURE_PATH)
        self.assertGreater(len(list(events_iter)), 20)
        self.assertEqual(stats["corrupted_lines"], 1)
        self.assertEqual(_parse().attrs["corrupted_lines"], 1)

    def test_source_ip_not_in_output_and_hash_consistent(self) -> None:
        df = _parse()
        serialized = df.to_json(date_format="iso")
        for raw_ip in ("203.0.113.10", "198.51.100.77", "192.0.2.55", "203.0.113.99"):
            self.assertNotIn(raw_ip, serialized)

        by_raw_id = df.set_index("raw_session_id")
        # Same source IP -> same hash (needed for group split)
        self.assertEqual(
            by_raw_id.loc["s002_bf", "src_ip_hash"],
            by_raw_id.loc["s005_malware", "src_ip_hash"],
        )
        self.assertEqual(by_raw_id.loc["s002_bf", "src_ip_hash"], hash_ip("198.51.100.77", SALT))

    def test_hash_depends_on_salt(self) -> None:
        self.assertNotEqual(hash_ip("198.51.100.77", "salt-a"), hash_ip("198.51.100.77", "salt-b"))

    def test_commands_are_masked_but_download_urls_kept(self) -> None:
        df = _parse().set_index("raw_session_id")
        row = df.loc["s005_malware"]
        self.assertNotIn("198.51.100.200", " ".join(row["commands"]))
        self.assertIn("<URL>", row["commands"][0])
        # URLs stay as IoCs for the analyst-utility metrics
        self.assertEqual(list(row["download_urls"]), ["http://198.51.100.200/dropper.sh"])
        self.assertEqual(sanitize_command("ssh root@10.0.0.5 -p 22"), "ssh root@<IP> -p 22")

    def test_failed_command_not_duplicated_and_fallback_duration(self) -> None:
        human_row = _parse().set_index("raw_session_id").loc["s004_human"]
        self.assertEqual(human_row["command_count"], 4)
        self.assertEqual(human_row["failed_command_count"], 1)
        self.assertEqual(
            list(human_row["commands"]),
            ["ls -la", "ca /etc/passwd", "cat /etc/passwd", "pwd"],
        )
        self.assertEqual(list(human_row["command_iats"]), [5.5, 3.5, 5.0])
        # No session.closed event -> duration = last - first timestamp
        self.assertAlmostEqual(human_row["duration_sec"], 18.0, places=3)

    def test_first_cmd_delay(self) -> None:
        df = _parse().set_index("raw_session_id")
        self.assertAlmostEqual(df.loc["s004_human", "first_cmd_delay_sec"], 2.0, places=3)
        self.assertTrue(pd.isna(df.loc["s002_bf", "first_cmd_delay_sec"]))  # no login success, no cmds

    def test_rule_hints_match_five_patterns(self) -> None:
        hints = _parse().set_index("raw_session_id")["rule_hint_label_id"].to_dict()
        self.assertEqual(hints["s001_recon"], BehaviorClass.RECON_SCAN)
        self.assertEqual(hints["s002_bf"], BehaviorClass.BRUTE_FORCE)
        self.assertEqual(hints["s003_bot"], BehaviorClass.AUTOMATED_BOT)
        self.assertEqual(hints["s004_human"], BehaviorClass.HUMAN_INTERACTIVE)
        self.assertEqual(hints["s005_malware"], BehaviorClass.MALWARE_DELIVERY)

    def test_plain_curl_is_not_malware(self) -> None:
        def hint(cmds):
            return infer_rule_label(
                commands=cmds, command_iats=[], failed_command_count=0,
                login_failed_count=0, file_download_count=0,
            )

        self.assertEqual(hint(["curl ifconfig.me"]), BehaviorClass.RECON_SCAN)
        self.assertEqual(hint(["curl -O <URL>"]), BehaviorClass.MALWARE_DELIVERY)
        self.assertEqual(hint(["curl <URL> | sh"]), BehaviorClass.MALWARE_DELIVERY)

    def test_fast_mirai_bot_with_failed_router_cmds_is_bot_not_human(self) -> None:
        # Mirai blasts enable/system/shell/sh; even with network jitter it stays automated_bot
        label = infer_rule_label(
            commands=["sh", "shell", "enable", "system"],
            command_iats=[0.1, 2.4, 0.2],
            failed_command_count=2,
            login_failed_count=0,
            file_download_count=0,
        )
        self.assertEqual(label, BehaviorClass.AUTOMATED_BOT)

    def test_single_shot_failed_login_vs_pure_banner_scan(self) -> None:
        # 1 failed login, 0 login success, 0 commands -> credential stuffing (brute_force)
        self.assertEqual(
            infer_rule_label(
                commands=[],
                command_iats=[],
                failed_command_count=0,
                login_failed_count=1,
                file_download_count=0,
                login_success_count=0,
            ),
            BehaviorClass.BRUTE_FORCE,
        )
        # 0 login attempts, 0 commands -> pure banner/port scan (recon_scan)
        self.assertEqual(
            infer_rule_label(
                commands=[],
                command_iats=[],
                failed_command_count=0,
                login_failed_count=0,
                file_download_count=0,
                login_success_count=0,
            ),
            BehaviorClass.RECON_SCAN,
        )

    def test_same_session_id_on_two_sensors_not_merged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for name, ip, sensor in (("a.jsonl", "1.1.1.1", "s1"), ("b.jsonl", "2.2.2.2", "s2")):
                event = {
                    "eventid": "cowrie.login.failed", "timestamp": "2026-01-01T00:00:00Z",
                    "session": "abc123", "src_ip": ip, "sensor": sensor,
                    "username": "r", "password": "p",
                }
                (tmp_dir / name).write_text(json.dumps(event) + "\n", encoding="utf-8")

            df = parse_sessions(tmp_dir, salt=SALT)
            self.assertEqual(len(df), 2)
            self.assertEqual(df["session_id"].nunique(), 2)
            self.assertEqual(df["login_failed_count"].tolist(), [1, 1])
            self.assertEqual(df["src_ip_hash"].nunique(), 2)

    def test_rotated_filenames_and_localhost_sensor_subfolders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for node_dir, ip in (("cowrie-logs-node1", "1.1.1.1"), ("cowrie-logs-node2", "2.2.2.2")):
                sub = root / node_dir
                sub.mkdir()
                ev = {
                    "eventid": "cowrie.login.failed",
                    "timestamp": "2026-01-01T00:00:00Z",
                    "session": "dup999",
                    "src_ip": ip,
                    "sensor": "localhost",
                    "username": "root",
                    "password": "123",
                }
                # Rotated JSON filename should be picked up; plain .log and .gitignore ignored
                (sub / "cowrie.json.2024-10-24").write_text(json.dumps(ev) + "\n", encoding="utf-8")
                (sub / "cowrie.log.2024-10-24").write_text("plain text log\n", encoding="utf-8")
                (sub / ".gitignore").write_text("*\n", encoding="utf-8")

            df = parse_sessions(root, source_dataset="kaggle", salt=SALT)
            self.assertEqual(len(df), 2)
            self.assertEqual(
                sorted(df["session_id"].tolist()),
                [
                    "kaggle:cowrie-logs-node1:dup999",
                    "kaggle:cowrie-logs-node2:dup999",
                ],
            )
            self.assertEqual(df.attrs["corrupted_lines"], 0)

    def test_parquet_roundtrip_dtypes_and_auto_label(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            parquet_path = Path(tmp_dir) / "cowrie_sessions.parquet"
            parse_sessions(
                FIXTURE_PATH, parquet_path, source_dataset="t", salt=SALT,
                use_rule_hint_as_label=True,
            )
            df = pd.read_parquet(parquet_path)
            self.assertEqual(tuple(df.columns), SESSION_COLUMNS)
            self.assertEqual(len(df), 5)
            self.assertFalse(df["label_id"].isna().any())
            self.assertTrue(pd.api.types.is_datetime64_any_dtype(df["start_time"]))

    def test_unlabeled_stays_null_without_auto_label(self) -> None:
        self.assertTrue(_parse()["label_id"].isna().all())


if __name__ == "__main__":
    unittest.main()
