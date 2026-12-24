"""Cowrie JSON/JSONL parser and session aggregator (SP1).

Reads raw Cowrie event logs (.json, .jsonl, .gz, and rotated cowrie.json.YYYY-MM-DD),
processes multi-node directories one sensor folder at a time to keep RAM usage low,
hashes source IPs, masks URLs/IPs in commands, and exports to Parquet.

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
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

import pandas as pd

from src.common.taxonomy import BehaviorClass, label_to_id
from src.m1_data_pipeline.anonymizer import get_salt, hash_ip, sanitize_command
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

# Known IoT/router botnet probes (Mirai, MikroTik, Cisco scanners) that often experience network lag
ROUTER_BOT_CMD_PATTERN = re.compile(
    r"^\s*(enable|system|linuxshell|config\s+terminal|/ip\s+cloud)\b",
    re.IGNORECASE,
)

# Typical interactive shell navigation/inspection commands used by humans
HUMAN_NAV_CMD_PATTERN = re.compile(
    r"^\s*(ls|cd|pwd|whoami|id|w|who|history|cat|less|more|head|tail|find|grep|ps|top|htop|netstat|ss|nano|vi|vim|clear|exit)\b",
    re.IGNORECASE,
)

_VALID_JSON_SUFFIXES = {".json", ".jsonl", ".gz"}
_GENERIC_SENSOR_NAMES = {"", "localhost"}
_MIN_UTC = datetime.min.replace(tzinfo=timezone.utc)


def parse_iso_timestamp(ts_value: Any) -> datetime | None:
    """Parse a Cowrie ISO-8601 timestamp string into a UTC datetime."""
    if not ts_value or not isinstance(ts_value, str):
        return None
    text = ts_value.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _is_cowrie_json_file(path: Path) -> bool:
    """Return True for Cowrie JSON logs (including rotated cowrie.json.YYYY-MM-DD)."""
    name_lower = path.name.lower()
    if name_lower.startswith(".") or "cowrie.log" in name_lower:
        return False
    if path.suffix.lower() in _VALID_JSON_SUFFIXES:
        return True
    return "cowrie.json" in name_lower


def iter_cowrie_events(file_path: str | Path) -> tuple[Iterator[dict[str, Any]], dict[str, int]]:
    """Stream JSON events from a .json, .jsonl, .gz, or rotated cowrie.json.* file.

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
            for line in (first_chunk, *handle):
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
    login_success_count: int = 0,
) -> int:
    """Heuristic class hint (0..4) following docs/labeling_guide.md.

    Class 5 (llm_agent) is never produced here. It only comes from verified
    LLM agent traces (Honey for the Agent or lab runs).
    """
    if file_download_count > 0 or PAYLOAD_CMD_PATTERN.search("\n".join(commands)):
        return int(BehaviorClass.MALWARE_DELIVERY)

    cmd_count = len(commands)
    if cmd_count > MAX_COMMANDS_RECON:
        # Router/IoT botnet command sequences remain automated_bot even under network jitter
        if any(ROUTER_BOT_CMD_PATTERN.search(c) for c in commands):
            return int(BehaviorClass.AUTOMATED_BOT)

        iat_std = statistics.pstdev(command_iats) if len(command_iats) >= 2 else 0.0
        iat_mean = statistics.fmean(command_iats) if command_iats else 0.0
        has_human_nav = any(HUMAN_NAV_CMD_PATTERN.search(c) for c in commands)

        if has_human_nav and (
            iat_std > BOT_MAX_IAT_STD or (iat_mean >= 1.0 and failed_command_count > 0)
        ):
            return int(BehaviorClass.HUMAN_INTERACTIVE)
        return int(BehaviorClass.AUTOMATED_BOT)

    # Single-shot credential stuffing: failed auth only, never entered shell
    if cmd_count == 0 and login_success_count == 0 and login_failed_count >= 1:
        return int(BehaviorClass.BRUTE_FORCE)

    # Multi-attempt brute-force inside one session before <=2 quick commands
    if login_failed_count >= MIN_FAILED_LOGINS_BF:
        return int(BehaviorClass.BRUTE_FORCE)

    return int(BehaviorClass.RECON_SCAN)


class _SessionAccumulator:
    """Compact per-session state so raw event dicts do not pile up in RAM."""

    __slots__ = (
        "raw_session_id",
        "sensor",
        "event_count",
        "first_dt",
        "last_dt",
        "src_ip",
        "src_ip_key",
        "protocol",
        "protocol_key",
        "closed_duration",
        "closed_key",
        "login_success_count",
        "login_failed_count",
        "first_login_success_dt",
        "usernames",
        "passwords",
        "creds",
        "cmd_entries",
        "failed_command_count",
        "file_transfer_count",
        "url_entries",
        "shasum_entries",
    )

    def __init__(self, raw_session_id: str, sensor: str) -> None:
        self.raw_session_id = raw_session_id
        self.sensor = sensor
        self.event_count = 0
        self.first_dt: datetime | None = None
        self.last_dt: datetime | None = None

        self.src_ip: str | None = None
        self.src_ip_key: tuple[bool, datetime, int] | None = None
        self.protocol: str = "unknown"
        self.protocol_key: tuple[bool, datetime, int] | None = None
        self.closed_duration: float | None = None
        self.closed_key: tuple[bool, datetime, int] | None = None

        self.login_success_count = 0
        self.login_failed_count = 0
        self.first_login_success_dt: datetime | None = None
        self.usernames: set[str] | None = None
        self.passwords: set[str] | None = None
        self.creds: set[tuple[str, str]] | None = None

        self.cmd_entries: list[tuple[bool, datetime, int, datetime | None, str]] | None = None
        self.failed_command_count = 0

        self.file_transfer_count = 0
        self.url_entries: list[tuple[bool, datetime, int, str]] | None = None
        self.shasum_entries: list[tuple[bool, datetime, int, str]] | None = None

    def add_event(self, ev: dict[str, Any], seq_idx: int) -> None:
        self.event_count += 1
        dt = parse_iso_timestamp(ev.get("timestamp"))
        order_key = (dt is None, dt or _MIN_UTC, seq_idx)

        if dt is not None:
            if self.first_dt is None or dt < self.first_dt:
                self.first_dt = dt
            if self.last_dt is None or dt > self.last_dt:
                self.last_dt = dt

        raw_ip = ev.get("src_ip")
        if raw_ip and (self.src_ip_key is None or order_key < self.src_ip_key):
            self.src_ip = str(raw_ip)
            self.src_ip_key = order_key

        raw_proto = ev.get("protocol")
        if raw_proto and (self.protocol_key is None or order_key < self.protocol_key):
            cleaned_proto = str(raw_proto).strip().lower()
            if cleaned_proto and cleaned_proto != "unknown":
                self.protocol = cleaned_proto
                self.protocol_key = order_key

        event_id = ev.get("eventid")
        if not event_id:
            return
        event_id = str(event_id).strip()

        if event_id in ("cowrie.login.success", "cowrie.login.failed"):
            if event_id == "cowrie.login.success":
                self.login_success_count += 1
                if dt is not None and (
                    self.first_login_success_dt is None or dt < self.first_login_success_dt
                ):
                    self.first_login_success_dt = dt
            else:
                self.login_failed_count += 1

            user = str(ev.get("username", "") or "")
            pwd = str(ev.get("password", "") or "")
            if user:
                if self.usernames is None:
                    self.usernames = set()
                self.usernames.add(user)
            if pwd:
                if self.passwords is None:
                    self.passwords = set()
                self.passwords.add(pwd)
            if user or pwd:
                if self.creds is None:
                    self.creds = set()
                self.creds.add((user, pwd))

        elif event_id == "cowrie.command.input":
            if self.cmd_entries is None:
                self.cmd_entries = []
            cmd_text = str(ev.get("input", "") or "").strip()
            self.cmd_entries.append((order_key[0], order_key[1], order_key[2], dt, cmd_text))

        elif event_id == "cowrie.command.failed":
            self.failed_command_count += 1

        elif event_id in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            self.file_transfer_count += 1
            url = str(ev.get("url", "") or "").strip()
            shasum = str(ev.get("shasum", "") or "").strip()
            if url:
                if self.url_entries is None:
                    self.url_entries = []
                self.url_entries.append((order_key[0], order_key[1], order_key[2], url))
            if shasum:
                if self.shasum_entries is None:
                    self.shasum_entries = []
                self.shasum_entries.append((order_key[0], order_key[1], order_key[2], shasum))

        elif event_id == "cowrie.session.closed":
            raw_dur = ev.get("duration")
            if raw_dur is not None:
                try:
                    val = float(raw_dur)
                    if not math.isnan(val) and val >= 0.0:
                        if self.closed_key is None or order_key >= self.closed_key:
                            self.closed_duration = val
                            self.closed_key = order_key
                except (TypeError, ValueError):
                    pass

    def finalize(
        self,
        *,
        source_dataset: str,
        fixed_label: int | str | None,
        effective_salt: str,
        ip_cache: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        commands: list[str] = []
        cmd_timestamps: list[datetime | None] = []
        if self.cmd_entries:
            self.cmd_entries.sort(key=lambda item: (item[0], item[1], item[2]))
            for _, _, _, dt, cmd_text in self.cmd_entries:
                commands.append(sanitize_command(cmd_text))
                cmd_timestamps.append(dt)

        command_iats: list[float] = []
        for i in range(1, len(cmd_timestamps)):
            prev_dt, curr_dt = cmd_timestamps[i - 1], cmd_timestamps[i]
            if prev_dt is not None and curr_dt is not None:
                command_iats.append(round(max(0.0, (curr_dt - prev_dt).total_seconds()), 6))

        first_cmd_delay: float | None = None
        if (
            self.first_login_success_dt is not None
            and cmd_timestamps
            and cmd_timestamps[0] is not None
        ):
            first_cmd_delay = round(
                max(0.0, (cmd_timestamps[0] - self.first_login_success_dt).total_seconds()), 6
            )

        if self.closed_duration is not None:
            duration_sec = round(self.closed_duration, 6)
        elif self.first_dt is not None and self.last_dt is not None:
            duration_sec = round(max(0.0, (self.last_dt - self.first_dt).total_seconds()), 6)
        else:
            duration_sec = 0.0

        download_urls: list[str] = []
        if self.url_entries:
            self.url_entries.sort(key=lambda item: (item[0], item[1], item[2]))
            seen_u: set[str] = set()
            for _, _, _, u in self.url_entries:
                if u not in seen_u:
                    seen_u.add(u)
                    download_urls.append(u)

        download_shasums: list[str] = []
        if self.shasum_entries:
            self.shasum_entries.sort(key=lambda item: (item[0], item[1], item[2]))
            seen_s: set[str] = set()
            for _, _, _, s in self.shasum_entries:
                if s not in seen_s:
                    seen_s.add(s)
                    download_shasums.append(s)

        if self.src_ip is None:
            ip_hash = "unknown"
        elif ip_cache is not None and self.src_ip in ip_cache:
            ip_hash = ip_cache[self.src_ip]
        else:
            ip_hash = hash_ip(self.src_ip, salt=effective_salt)
            if ip_cache is not None:
                ip_cache[self.src_ip] = ip_hash

        rule_hint_id = infer_rule_label(
            commands=commands,
            command_iats=command_iats,
            failed_command_count=self.failed_command_count,
            login_failed_count=self.login_failed_count,
            file_download_count=self.file_transfer_count,
            login_success_count=self.login_success_count,
        )

        resolved_label: int | None = None
        if fixed_label is not None:
            resolved_label = label_to_id(fixed_label)

        uid_parts = [source_dataset] + ([self.sensor] if self.sensor else []) + [self.raw_session_id]

        return {
            "session_id": ":".join(uid_parts),
            "raw_session_id": self.raw_session_id,
            "source_dataset": source_dataset,
            "protocol": self.protocol,
            "src_ip_hash": ip_hash,
            "start_time": self.first_dt,
            "duration_sec": duration_sec,
            "event_count": self.event_count,
            "login_attempts": self.login_success_count + self.login_failed_count,
            "login_success_count": self.login_success_count,
            "login_failed_count": self.login_failed_count,
            "unique_usernames": len(self.usernames) if self.usernames else 0,
            "unique_passwords": len(self.passwords) if self.passwords else 0,
            "unique_creds_count": len(self.creds) if self.creds else 0,
            "commands": commands,
            "command_count": len(commands),
            "failed_command_count": self.failed_command_count,
            "command_iats": command_iats,
            "first_cmd_delay_sec": first_cmd_delay,
            "file_transfer_count": self.file_transfer_count,
            "download_urls": download_urls,
            "download_shasums": download_shasums,
            "rule_hint_label_id": rule_hint_id,
            "label_id": resolved_label,
        }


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
    acc = _SessionAccumulator(str(raw_session_id), sensor)
    for idx, ev in enumerate(events):
        acc.add_event(ev, idx)
    return acc.finalize(
        source_dataset=source_dataset,
        fixed_label=fixed_label,
        effective_salt=get_salt(salt),
    )


def _collect_log_groups(inputs: str | Path | Iterable[str | Path]) -> list[tuple[str, list[Path]]]:
    """Collect Cowrie JSON log files grouped by sensor directory.

    Returns a list of (fallback_sensor_name, sorted_files). When an input is a
    directory containing multiple node subfolders (like logs/cowrie-logs-*/...),
    each subfolder becomes its own group with fallback_sensor_name = folder.name.
    """
    if isinstance(inputs, (str, Path)):
        raw_items = [Path(inputs)]
    else:
        raw_items = [Path(p) for p in inputs]

    grouped: dict[Path, tuple[str, list[Path]]] = {}
    for item in raw_items:
        if item.is_dir():
            root_resolved = item.resolve()
            for child in sorted(item.rglob("*")):
                if child.is_file() and _is_cowrie_json_file(child):
                    parent_resolved = child.parent.resolve()
                    fallback_sensor = "" if parent_resolved == root_resolved else child.parent.name
                    if parent_resolved not in grouped:
                        grouped[parent_resolved] = (fallback_sensor, [])
                    grouped[parent_resolved][1].append(child)
        elif item.is_file():
            parent_resolved = item.parent.resolve()
            if parent_resolved not in grouped:
                grouped[parent_resolved] = ("", [])
            grouped[parent_resolved][1].append(item)
        else:
            raise FileNotFoundError(f"Input path does not exist: {item}")

    return [grouped[k] for k in sorted(grouped.keys())]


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

    Processes one sensor directory at a time so multi-GB datasets stay low-RAM.
    df.attrs["corrupted_lines"] holds the number of skipped bad lines.
    """
    effective_salt = get_salt(salt)
    ip_cache: dict[str, str] = {}
    label_lookup = session_labels or {}

    log_groups = _collect_log_groups(input_paths)
    rows: list[dict[str, Any]] = []
    corrupted_total = 0

    for fallback_sensor, group_files in log_groups:
        accumulators: dict[tuple[str, str], _SessionAccumulator] = {}
        seq_idx = 0

        for log_file in group_files:
            events_iter, stats = iter_cowrie_events(log_file)
            for ev in events_iter:
                raw_sid = ev.get("session")
                if raw_sid is None:
                    continue
                sid = str(raw_sid).strip()
                if not sid:
                    continue

                raw_sensor = str(ev.get("sensor", "") or "").strip()
                sensor = (
                    fallback_sensor
                    if raw_sensor.lower() in _GENERIC_SENSOR_NAMES and fallback_sensor
                    else raw_sensor
                )

                key = (sensor, sid)
                acc = accumulators.get(key)
                if acc is None:
                    acc = _SessionAccumulator(sid, sensor)
                    accumulators[key] = acc
                acc.add_event(ev, seq_idx)
                seq_idx += 1

            corrupted_total += stats["corrupted_lines"]

        # Finalize this sensor folder and release its accumulators immediately
        for (_, raw_sid), acc in accumulators.items():
            summary = acc.finalize(
                source_dataset=source_dataset,
                fixed_label=label_lookup.get(raw_sid, fixed_label),
                effective_salt=effective_salt,
                ip_cache=ip_cache,
            )
            if summary["label_id"] is None and use_rule_hint_as_label:
                summary["label_id"] = summary["rule_hint_label_id"]
            rows.append(summary)

        accumulators.clear()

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
        "--session-labels",
        default=None,
        help="JSON {cowrie_session_id: class} (e.g. the lab generator's --join output).",
    )
    parser.add_argument(
        "--auto-label",
        action="store_true",
        help="Fill missing label_id with the rule hint. Only for quick exploration, "
        "not for training/evaluation (circular).",
    )
    return parser


if __name__ == "__main__":
    args = _build_cli().parse_args()
    labels_map = None
    if args.session_labels:
        import json as _json

        labels_map = _json.loads(Path(args.session_labels).read_text(encoding="utf-8"))
    result_df = parse_sessions(
        args.input,
        args.output,
        source_dataset=args.source,
        fixed_label=args.fixed_label,
        session_labels=labels_map,
        use_rule_hint_as_label=args.auto_label,
    )
    print(
        f"Parsed {len(result_df)} sessions -> {args.output} "
        f"(skipped {result_df.attrs['corrupted_lines']} corrupted lines)"
    )
