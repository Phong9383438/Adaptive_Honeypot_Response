"""Unified session table schema shared across data loaders (SP1)."""

from __future__ import annotations

# Ordered columns stored in interim session Parquet files.
SESSION_COLUMNS: tuple[str, ...] = (
    "session_id",
    "raw_session_id",
    "source_dataset",
    "protocol",
    "src_ip_hash",  # for group split only, never use as a model feature
    "start_time",
    "duration_sec",
    "event_count",
    "login_attempts",
    "login_success_count",
    "login_failed_count",
    "unique_usernames",
    "unique_passwords",
    "unique_creds_count",
    "commands",  # sanitized: URLs -> <URL>, IPv4 -> <IP>
    "command_count",
    "failed_command_count",
    "command_iats",
    "first_cmd_delay_sec",  # first successful login -> first command (null if none)
    "file_transfer_count",  # file_download + file_upload events
    "download_urls",  # raw malware URLs kept as IoCs (not attacker source IPs)
    "download_shasums",
    "rule_hint_label_id",  # heuristic hint only, NOT a ground-truth label
    "label_id",  # ground truth (lab / Honey for the Agent) or null
)
