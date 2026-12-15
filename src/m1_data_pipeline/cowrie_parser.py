"""Cowrie JSON/JSONL parser and session aggregator (SP1).

Reads raw Cowrie event logs (.json, .jsonl, .gz), groups events by
(sensor, session), hashes source IPs, masks URLs/IPs in commands,
computes session-level fields, and exports to Parquet.

NOTE: rule_hint_label_id is only a quick heuristic hint. Do not train on it
as if it were ground truth, because the features use the same signals.
"""

from __future__ import annotations

import argparse
import gzip
import json
import math
import re
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

import pandas as pd

from src.common.taxonomy import BehaviorClass, label_to_id
from src.m1_data_pipeline.anonymizer import hash_ip, sanitize_command
from src.m1_data_pipeline.schema import SESSION_COLUMNS

# Payload download / execution markers. Plain "curl x" is NOT enough
# (curl ifconfig.me is harmless recon), so curl needs -o/-O or a pipe to sh.
PAYLOAD_CMD_PATTERN = re.compile(
    r"\b(wget|tftp|ftpget|busybox\s+wget)\b"
    r"|chmod\s+\+x"
    r"|\bcurl\b[^\n]*(\s-[a-zA-Z]*[oO]\b|\|\s*(ba)?sh\b)",
    re.IGNORECASE,
)

# Heuristic thresholds (keep in sync with docs/labeling_guide.md)
MIN_FAILED_LOGINS_BF = 3
MAX_COMMANDS_RECON = 2
BOT_MAX_IAT_STD = 0.5


def parse_iso_timestamp(ts_value: Any) -> datetime | None:
    """Parse a Cowrie ISO-8601 timestamp string into a UTC datetime."""
    if not ts_value or not isinstance(ts_value, str):
        return None
    text = ts_value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def iter_cowrie_events(file_path: str | Path) -> tuple[Iterator[dict[str, Any]], dict[str, int]]:
    """Stream JSON events from a .json, .jsonl, or .gz Cowrie log file.

    Supports line-delimited JSON and JSON array files. Returns
    (event_iterator, stats). stats is filled while the iterator is consumed.
    """
    path = Path(file_path)
    stats = {"total_records": 0, "corrupted_lines": 0}

    def _open_text(p: Path):
        if p.suffix.lower() == ".gz":
            return gzip.open(p, mode="rt", encoding="utf-8", errors="replace")
        return p.open(mode="r", encoding="utf-8", errors="replace")

    def _generator() -> Iterator[dict[str, Any]]:
        with _open_text(path) as handle:
            first_chunk = ""
            for raw_line in handle:
                stripped = raw_line.strip()
                if stripped:
                    first_chunk = stripped
                    break

            if not first_chunk:
                return

            # JSON array export
            if first_chunk.startswith("["):
                handle.seek(0)
                try:
                    payload = json.load(handle)
                    if isinstance(payload, list):
                        for item in payload:
                            if isinstance(item, dict):
                                stats["total_records"] += 1
                                yield item
                            else:
                                stats["corrupted_lines"] += 1
                except json.JSONDecodeError:
                    stats["corrupted_lines"] += 1
                return

            # Normal JSON Lines
            for line in [first_chunk, *handle]:
                text = line.strip()
                if not text:
                    continue
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError:
                    stats["corrupted_lines"] += 1
                    continue
                if isinstance(obj, dict):
                    stats["total_records"] += 1
                    yield obj
                else:
                    stats["corrupted_lines"] += 1

    return _generator(), stats


def infer_rule_label(
    *,
    commands: list[str],
    command_iats: list[float],
    failed_command_count: int,
    login_failed_count: int,
    file_download_count: int,
) -> int:
    """Heuristic class hint (0..4) following docs/labeling_guide.md.

    Class 5 (llm_agent) is never produced here. It only comes from verified
    LLM agent traces (Honey for the Agent or lab runs).
    """
    if file_download_count > 0 or PAYLOAD_CMD_PATTERN.search("\n".join(commands)):
        return int(BehaviorClass.MALWARE_DELIVERY)

    cmd_count = len(commands)
    if cmd_count > MAX_COMMANDS_RECON:
        iat_std = statistics.pstdev(command_iats) if len(command_iats) >= 2 else 0.0
        # Irregular timing or typos -> a person; fast and even -> a script
        if iat_std > BOT_MAX_IAT_STD or failed_command_count > 0:
            return int(BehaviorClass.HUMAN_INTERACTIVE)
        return int(BehaviorClass.AUTOMATED_BOT)

    if login_failed_count >= MIN_FAILED_LOGINS_BF:
        return int(BehaviorClass.BRUTE_FORCE)

    return int(BehaviorClass.RECON_SCAN)


def summarize_session_events(
    raw_session_id: str,
    events: list[dict[str, Any]],
    *,
    source_dataset: str = "cowrie",
    sensor: str = "",
    fixed_label: int | str | None = None,
    salt: str | None = None,
) -> dict[str, Any]:
    """Aggregate all events of one Cowrie session into one flat dict.

    Works offline (batch) and can be reused later in the sandbox bridge.
    """
    parsed_events: list[tuple[int, datetime | None, dict[str, Any]]] = [
        (idx, parse_iso_timestamp(ev.get("timestamp")), ev)
        for idx, ev in enumerate(events)
    ]
    parsed_events.sort(
        key=lambda item: (
            item[1] is None,
            item[1] or datetime.min.replace(tzinfo=timezone.utc),
            item[0],
        )
    )

    src_ip: str | None = None
    protocol: str = "unknown"
    closed_duration: float | None = None
    timestamps: list[datetime] = []

    login_success_count = 0
    login_failed_count = 0
    first_login_success_dt: datetime | None = None
    usernames: set[str] = set()
    passwords: set[str] = set()
    creds: set[tuple[str, str]] = set()

    commands: list[str] = []
    cmd_timestamps: list[datetime | None] = []
    failed_command_count = 0

    file_transfer_count = 0
    download_urls: list[str] = []
    seen_urls: set[str] = set()
    download_shasums: list[str] = []
    seen_shasums: set[str] = set()

    for _, dt, ev in parsed_events:
        if dt is not None:
            timestamps.append(dt)

        if src_ip is None and ev.get("src_ip"):
            src_ip = str(ev["src_ip"])

        if protocol == "unknown" and ev.get("protocol"):
            protocol = str(ev["protocol"]).strip().lower()

        event_id = str(ev.get("eventid", "")).strip()

        if event_id in ("cowrie.login.success", "cowrie.login.failed"):
            if event_id == "cowrie.login.success":
                login_success_count += 1
                if first_login_success_dt is None:
                    first_login_success_dt = dt
            else:
                login_failed_count += 1

            user = str(ev.get("username", "") or "")
            pwd = str(ev.get("password", "") or "")
            if user:
                usernames.add(user)
            if pwd:
                passwords.add(pwd)
            if user or pwd:
                creds.add((user, pwd))

        elif event_id == "cowrie.command.input":
            commands.append(str(ev.get("input", "") or "").strip())
            cmd_timestamps.append(dt)

        elif event_id == "cowrie.command.failed":
            # Same command already logged by command.input, so only count it
            failed_command_count += 1

        elif event_id in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            file_transfer_count += 1
            url = str(ev.get("url", "") or "").strip()
            shasum = str(ev.get("shasum", "") or "").strip()
            if url and url not in seen_urls:
                seen_urls.add(url)
                download_urls.append(url)
            if shasum and shasum not in seen_shasums:
                seen_shasums.add(shasum)
                download_shasums.append(shasum)

        elif event_id == "cowrie.session.closed":
            raw_dur = ev.get("duration")
            if raw_dur is not None:
                try:
                    val = float(raw_dur)
                    if not math.isnan(val) and val >= 0.0:
                        closed_duration = val
                except (TypeError, ValueError):
                    pass

    # Inter-arrival times only between command.input events
    command_iats: list[float] = []
    for i in range(1, len(cmd_timestamps)):
        prev_dt, curr_dt = cmd_timestamps[i - 1], cmd_timestamps[i]
        if prev_dt is not None and curr_dt is not None:
            command_iats.append(round(max(0.0, (curr_dt - prev_dt).total_seconds()), 6))

    first_cmd_delay: float | None = None
    if first_login_success_dt is not None and cmd_timestamps and cmd_timestamps[0] is not None:
        first_cmd_delay = round(
            max(0.0, (cmd_timestamps[0] - first_login_success_dt).total_seconds()), 6
        )

    start_dt = timestamps[0] if timestamps else None
    end_dt = timestamps[-1] if timestamps else None

    if closed_duration is not None:
        duration_sec = round(closed_duration, 6)
    elif start_dt is not None and end_dt is not None:
        duration_sec = round(max(0.0, (end_dt - start_dt).total_seconds()), 6)
    else:
        duration_sec = 0.0

    # Mask URLs/IPs first, then run the heuristic on the masked commands
    clean_commands = [sanitize_command(c) for c in commands]

    rule_hint_id = infer_rule_label(
        commands=clean_commands,
        command_iats=command_iats,
        failed_command_count=failed_command_count,
        login_failed_count=login_failed_count,
        file_download_count=file_transfer_count,
    )

    resolved_label: int | None = None
    if fixed_label is not None:
        resolved_label = label_to_id(fixed_label)

    # Sensor is part of the key because short session IDs can repeat across sensors
    uid_parts = [source_dataset] + ([sensor] if sensor else []) + [str(raw_session_id)]

    return {
        "session_id": ":".join(uid_parts),
        "raw_session_id": str(raw_session_id),
        "source_dataset": source_dataset,
        "protocol": protocol,
        "src_ip_hash": hash_ip(src_ip, salt=salt),
        "start_time": start_dt,
        "duration_sec": duration_sec,
        "event_count": len(events),
        "login_attempts": login_success_count + login_failed_count,
        "login_success_count": login_success_count,
        "login_failed_count": login_failed_count,
        "unique_usernames": len(usernames),
        "unique_passwords": len(passwords),
        "unique_creds_count": len(creds),
        "commands": clean_commands,
        "command_count": len(clean_commands),
        "failed_command_count": failed_command_count,
        "command_iats": command_iats,
        "first_cmd_delay_sec": first_cmd_delay,
        "file_transfer_count": file_transfer_count,
        "download_urls": download_urls,
        "download_shasums": download_shasums,
        "rule_hint_label_id": rule_hint_id,
        "label_id": resolved_label,
    }


def _collect_log_files(inputs: str | Path | Iterable[str | Path]) -> list[Path]:
    """Expand file and directory paths into a sorted list of log files."""
    if isinstance(inputs, (str, Path)):
        raw_items = [Path(inputs)]
    else:
        raw_items = [Path(p) for p in inputs]

    files: list[Path] = []
    valid_suffixes = {".json", ".jsonl", ".gz"}
    for item in raw_items:
        if item.is_dir():
            for child in sorted(item.rglob("*")):
                if child.is_file() and child.suffix.lower() in valid_suffixes:
                    files.append(child)
        elif item.is_file():
            files.append(item)
        else:
            raise FileNotFoundError(f"Input path does not exist: {item}")
    return files


def parse_sessions(
    input_paths: str | Path | Iterable[str | Path],
    output_parquet_path: str | Path | None = None,
    *,
    source_dataset: str = "cowrie",
    fixed_label: int | str | None = None,
    session_labels: dict[str, int | str] | None = None,
    use_rule_hint_as_label: bool = False,
    salt: str | None = None,
) -> pd.DataFrame:
    """Parse Cowrie JSON logs into a session-level DataFrame (optionally Parquet).

    df.attrs["corrupted_lines"] holds the number of skipped bad lines.
    """
    log_files = _collect_log_files(input_paths)
    grouped_events: dict[tuple[str, str], list[dict[str, Any]]] = {}
    corrupted_total = 0

    for log_file in log_files:
        events_iter, stats = iter_cowrie_events(log_file)
        for ev in events_iter:
            raw_sid = ev.get("session")
            if raw_sid is None:
                continue
            sid = str(raw_sid).strip()
            if not sid:
                continue
            sensor = str(ev.get("sensor", "") or "").strip()
            grouped_events.setdefault((sensor, sid), []).append(ev)
        corrupted_total += stats["corrupted_lines"]

    rows: list[dict[str, Any]] = []
    label_lookup = session_labels or {}

    for (sensor, raw_sid), ev_list in grouped_events.items():
        summary = summarize_session_events(
            raw_sid,
            ev_list,
            source_dataset=source_dataset,
            sensor=sensor,
            fixed_label=label_lookup.get(raw_sid, fixed_label),
            salt=salt,
        )
        if summary["label_id"] is None and use_rule_hint_as_label:
            summary["label_id"] = summary["rule_hint_label_id"]
        rows.append(summary)

    df = pd.DataFrame(rows, columns=list(SESSION_COLUMNS))
    df["start_time"] = pd.to_datetime(df["start_time"], utc=True)
    df["label_id"] = df["label_id"].astype("Int8")
    df.attrs["corrupted_lines"] = corrupted_total

    if output_parquet_path is not None:
        out_path = Path(output_parquet_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_parquet(out_path, engine="pyarrow", index=False)

    return df


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Parse Cowrie JSON/JSONL logs into a session-level Parquet table."
    )
    parser.add_argument("-i", "--input", nargs="+", required=True, help="Log file(s) or directory.")
    parser.add_argument("-o", "--output", required=True, help="Output Parquet path.")
    parser.add_argument("--source", default="cowrie_public", help="Value for source_dataset.")
    parser.add_argument("--fixed-label", default=None, help="Class name/ID for all sessions.")
    parser.add_argument(
        "--auto-label",
        action="store_true",
        help="Fill missing label_id with the rule hint. Only for quick exploration, "
        "not for training/evaluation (circular).",
    )
    return parser


if __name__ == "__main__":
    args = _build_cli().parse_args()
    result_df = parse_sessions(
        args.input,
        args.output,
        source_dataset=args.source,
        fixed_label=args.fixed_label,
        use_rule_hint_as_label=args.auto_label,
    )
    print(
        f"Parsed {len(result_df)} sessions -> {args.output} "
        f"(skipped {result_df.attrs['corrupted_lines']} corrupted lines)"
    )
