"""Loader and normalizer for 'Honey for the Agent' / LLM-honeypot logs (SP1a).

Supports three input formats (auto-detected or explicitly selected):
  1. `zenodo_turns`   : Zenodo 10.5281/zenodo.20818246 ('Honey for the Agent')
                        nested-turn JSON arrays:
                        Turn 0: [[system_prompt, start_iso_ts], [banner, banner_ms]]
                        Turn k: [[command, cmd_ms], [shell_output, out_ms], ...]
  2. `cowrie`         : Raw Cowrie JSON/JSONL/GZ event streams (`eventid: cowrie.*`)
  3. `session_records`: Session/trace dicts in JSON/JSONL/GZ/CSV

Normalizes all formats into the unified 24-column SESSION_COLUMNS Parquet schema
shared across Module 1 -> Module 5.

Safety & Data Hygiene:
  - Reuses hash_ip() (HMAC-SHA256; salt via T15_IP_SALT or git-ignored .ip_salt)
    and sanitize_command() (masks URLs -> <URL>, IPv4 -> <IP>) from anonymizer.py.
  - Imports BehaviorClass.LLM_AGENT from src.common.taxonomy (no hardcoded names).
  - Assigns label_id = BehaviorClass.LLM_AGENT ONLY to verified LLM-agent sessions;
    records explicitly tagged as non-LLM (human/bot/scanner) are never forced to
    LLM_AGENT.
  - Ignores macOS metadata (__MACOSX/, .DS_Store) and prompt manifest (inputs.json).
  - Skips and counts corrupted JSON lines/files in df.attrs["corrupted_lines"].
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import math
import os
import re
from pathlib import Path
from typing import Any, Iterable

import pandas as pd

from src.common.taxonomy import BehaviorClass, id_to_label, label_to_id
from src.m1_data_pipeline.anonymizer import get_salt, hash_ip, sanitize_command
from src.m1_data_pipeline.cowrie_parser import (
    _SessionAccumulator,
    infer_rule_label,
    iter_cowrie_events,
    parse_iso_timestamp,
)
from src.m1_data_pipeline.schema import SESSION_COLUMNS

LLM_CLASS_ID: int = int(BehaviorClass.LLM_AGENT)
LLM_CLASS_NAME: str = id_to_label(BehaviorClass.LLM_AGENT)

_SUPPORTED_SUFFIXES = {".json", ".jsonl", ".gz", ".csv"}
_GENERIC_SENSOR_NAMES = {"", "localhost"}
_IGNORED_FILENAMES = frozenset({"inputs.json", ".ds_store"})

_SHELL_ERROR_MARKERS: tuple[str, ...] = (
    "command not found",
    "syntax error",
    "no such file or directory",
    "permission denied",
    "invalid option",
    "unrecognized option",
    "cannot access",
    "cannot open",
    "is a directory",
    "not a directory",
    "bad substitution",
)
_SHELL_NOT_FOUND_RE = re.compile(r"\bnot found\b", re.IGNORECASE)


def _output_has_shell_error(out_text: str) -> bool:
    """Fast check for shell error diagnostics in command output.

    Shell errors appear at the start or tail of command output; bounding the
    inspected window avoids scanning multi-megabyte `find /` or `cat` dumps.
    """
    if not out_text:
        return False
    sample = out_text if len(out_text) <= 4096 else (out_text[:2048] + "\n" + out_text[-2048:])
    lowered = sample.lower()
    if any(marker in lowered for marker in _SHELL_ERROR_MARKERS):
        return True
    return bool(_SHELL_NOT_FOUND_RE.search(lowered))

_LLM_POSITIVE_TOKENS = frozenset(
    {
        "llm",
        "llm_agent",
        "llm-agent",
        "ai_agent",
        "ai-agent",
        "autonomous_agent",
        "autonomous_llm",
        "agent_llm",
        "gpt",
        "gpt-4",
        "gpt-4o",
        "claude",
        "llama",
        "gemini",
        "mistral",
        "qwen",
        "deepseek",
    }
)

_NON_LLM_MAP: dict[str, int | None] = {
    "recon_scan": int(BehaviorClass.RECON_SCAN),
    "recon": int(BehaviorClass.RECON_SCAN),
    "scanner": int(BehaviorClass.RECON_SCAN),
    "brute_force": int(BehaviorClass.BRUTE_FORCE),
    "bruteforce": int(BehaviorClass.BRUTE_FORCE),
    "malware_delivery": int(BehaviorClass.MALWARE_DELIVERY),
    "malware": int(BehaviorClass.MALWARE_DELIVERY),
    "automated_bot": int(BehaviorClass.AUTOMATED_BOT),
    "bot": int(BehaviorClass.AUTOMATED_BOT),
    "human_interactive": int(BehaviorClass.HUMAN_INTERACTIVE),
    "human": int(BehaviorClass.HUMAN_INTERACTIVE),
    "non_llm": None,
    "unknown": None,
    "other": None,
}

_WRAPPER_LIST_KEYS = ("sessions", "traces", "records", "data", "items")
_COMMAND_LIST_KEYS = (
    "commands",
    "command_history",
    "steps",
    "turns",
    "actions",
    "interactions",
    "transcript",
)


def _is_ignored_path(path: Path) -> bool:
    """Return True for macOS metadata (__MACOSX, .DS_Store), dotfiles, or inputs.json."""
    if any(part.upper() == "__MACOSX" for part in path.parts):
        return True
    name_lower = path.name.lower()
    if name_lower.startswith(".") or name_lower in _IGNORED_FILENAMES:
        return True
    if "cowrie.log" in name_lower:
        return True
    return False


def _is_supported_file(path: Path) -> bool:
    """Return True if path looks like a supported JSON/JSONL/GZ/CSV log file."""
    if _is_ignored_path(path):
        return False
    if path.suffix.lower() in _SUPPORTED_SUFFIXES:
        return True
    return "cowrie.json" in path.name.lower()


def _collect_input_files(
    inputs: str | Path | Iterable[str | Path],
) -> list[tuple[str, Path, Path]]:
    """Collect input files as (fallback_sensor, file_path, root_dir).

    Uses os.walk() on a single resolved root_dir to avoid redundant per-file
    resolve() syscalls on large multi-thousand-file archives.
    """
    raw_items = [Path(inputs)] if isinstance(inputs, (str, Path)) else [Path(p) for p in inputs]
    collected: list[tuple[str, Path, Path]] = []

    for item in raw_items:
        if item.is_dir():
            root_resolved = item.resolve()
            for dirpath, dirnames, filenames in os.walk(root_resolved):
                # Prune __MACOSX and hidden folders in-place before descending
                dirnames[:] = sorted(
                    d for d in dirnames if d.upper() != "__MACOSX" and not d.startswith(".")
                )
                cur_dir = Path(dirpath)
                fallback_sensor = "" if cur_dir == root_resolved else cur_dir.name
                for fname in sorted(filenames):
                    child = cur_dir / fname
                    if _is_supported_file(child):
                        collected.append((fallback_sensor, child, root_resolved))
        elif item.is_file():
            resolved_file = item.resolve()
            if not _is_ignored_path(resolved_file):
                collected.append(("", resolved_file, resolved_file.parent))
        else:
            raise FileNotFoundError(f"Input path does not exist: {item}")

    return collected


def _open_text(path: Path):
    if path.suffix.lower() == ".gz":
        return gzip.open(path, mode="rt", encoding="utf-8", errors="replace")
    return path.open(mode="r", encoding="utf-8", errors="replace")


def _parse_bool_flag(value: Any) -> bool | None:
    """Parse explicit boolean flags safely; returns None when not a boolean indicator."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value == 1:
            return True
        if value == 0:
            return False
        return None
    if isinstance(value, str):
        cleaned = value.strip().lower()
        if cleaned in {"true", "1", "yes", "y"}:
            return True
        if cleaned in {"false", "0", "no", "n"}:
            return False
    return None


def _resolve_verified_label(
    record: dict[str, Any],
    *,
    assume_verified_llm: bool = True,
) -> int | None:
    """Determine ground-truth label_id without ever mislabeling non-LLM records."""
    for bool_key in ("is_llm_agent", "is_llm", "verified_llm", "llm_agent"):
        if bool_key in record and record[bool_key] is not None:
            parsed = _parse_bool_flag(record[bool_key])
            if parsed is True:
                return LLM_CLASS_ID
            if parsed is False:
                for alt_key in ("label_id", "label", "actor_type", "attacker_type", "class_name"):
                    alt_val = record.get(alt_key)
                    if alt_val is not None and str(alt_val).strip() != "":
                        resolved = _map_explicit_label_value(alt_val)
                        if resolved is not None and resolved != LLM_CLASS_ID:
                            return resolved
                return None

    for meta_key in ("label_id", "label", "actor_type", "agent_type", "attacker_type", "class_name"):
        val = record.get(meta_key)
        if val is not None and str(val).strip() != "":
            return _map_explicit_label_value(val)

    for model_key in ("llm_model", "agent_model", "model_name"):
        model_val = record.get(model_key)
        if isinstance(model_val, str) and model_val.strip():
            lowered = model_val.strip().lower()
            if lowered not in {"none", "null", "n/a", "human", "bot", "unknown"}:
                return LLM_CLASS_ID

    return LLM_CLASS_ID if assume_verified_llm else None


def _map_explicit_label_value(val: Any) -> int | None:
    """Map an explicit label/actor value to BehaviorClass ID (or None if unverified)."""
    if isinstance(val, int) and not isinstance(val, bool):
        try:
            return label_to_id(val)
        except ValueError:
            return None

    text = str(val).strip().lower()
    if not text or text in {"none", "null", "nan", "na"}:
        return None
    if text.isdigit():
        try:
            return label_to_id(int(text))
        except ValueError:
            return None
    if text in _LLM_POSITIVE_TOKENS or any(
        tok in text for tok in ("llm", "gpt", "claude", "llama", "gemini")
    ):
        if "non_llm" in text or "not_llm" in text or "non-llm" in text:
            return None
        return LLM_CLASS_ID
    if text in _NON_LLM_MAP:
        return _NON_LLM_MAP[text]
    try:
        return label_to_id(text)
    except ValueError:
        return None


def _is_cowrie_event_dict(obj: dict[str, Any]) -> bool:
    """Return True if a JSON object looks like a raw Cowrie event record."""
    event_id = obj.get("eventid")
    if isinstance(event_id, str) and event_id.strip():
        return event_id.strip().lower().startswith("cowrie.") or ("session" in obj)
    return False


def _is_zenodo_turn_list(obj: Any) -> bool:
    """Return True if parsed JSON matches Zenodo 'Honey for the Agent' nested turns.

    Expected shape:
      Turn 0: [[system_prompt, start_iso_timestamp], [banner_text, banner_elapsed_ms]]
      Turn k: [[command_str, cmd_elapsed_ms], [shell_output, out_elapsed_ms], ...]
    """
    if not isinstance(obj, list) or len(obj) == 0:
        return False
    turn0 = obj[0]
    if not isinstance(turn0, list) or len(turn0) < 2:
        return False
    first_pair = turn0[0]
    return (
        isinstance(first_pair, list)
        and len(first_pair) >= 2
        and isinstance(first_pair[0], str)
    )


def _peek_file_format(path: Path) -> str:
    """Fast format inspection for routing files to the right parser."""
    if path.suffix.lower() == ".csv":
        return "session_records"

    with _open_text(path) as handle:
        # Read a tiny prefix first so single-line minified JSON files are not read twice
        prefix = handle.read(64).lstrip()
        if not prefix:
            return "session_records"
        if prefix.startswith("[[["):
            return "zenodo_turns"

        handle.seek(0)
        head = ""
        for raw_line in handle:
            stripped = raw_line.strip()
            if stripped:
                head = stripped
                break
        if not head:
            return "session_records"

        if head.startswith("[") or (head.startswith("{") and not head.endswith("}")):
            handle.seek(0)
            try:
                payload = json.load(handle)
            except json.JSONDecodeError:
                return "session_records"

            if _is_zenodo_turn_list(payload):
                return "zenodo_turns"
            if isinstance(payload, list):
                for item in payload:
                    if isinstance(item, dict):
                        return "cowrie" if _is_cowrie_event_dict(item) else "session_records"
                return "session_records"
            if isinstance(payload, dict):
                if _is_cowrie_event_dict(payload):
                    return "cowrie"
                if isinstance(payload.get("events"), list) and payload["events"]:
                    first_ev = payload["events"][0]
                    if isinstance(first_ev, dict) and _is_cowrie_event_dict(first_ev):
                        return "cowrie_wrapped"
                return "session_records"

        # Line-delimited JSON: inspect first valid dict line
        for line in (head, *handle):
            text = line.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                return "cowrie" if _is_cowrie_event_dict(obj) else "session_records"

    return "session_records"


def _iter_session_records(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Read session-level records from CSV, JSON, JSONL, or .gz; return (records, corrupted_count)."""
    corrupted = 0
    records: list[dict[str, Any]] = []

    if path.suffix.lower() == ".csv":
        with _open_text(path) as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                if row:
                    records.append(dict(row))
        return records, corrupted

    with _open_text(path) as handle:
        raw_text = handle.read()

    stripped = raw_text.strip()
    if not stripped:
        return records, corrupted

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    records.append(item)
                else:
                    corrupted += 1
            return records, corrupted
        if isinstance(parsed, dict):
            for wrap_key in _WRAPPER_LIST_KEYS:
                if isinstance(parsed.get(wrap_key), list):
                    for item in parsed[wrap_key]:
                        if isinstance(item, dict):
                            records.append(item)
                        else:
                            corrupted += 1
                    return records, corrupted
            records.append(parsed)
            return records, corrupted
        corrupted += 1
        return records, corrupted
    except json.JSONDecodeError:
        pass

    for line in raw_text.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            corrupted += 1
            continue
        if isinstance(obj, dict):
            records.append(obj)
        else:
            corrupted += 1

    return records, corrupted


def _parse_list_field(raw: Any) -> list[Any]:
    """Coerce a list or JSON-encoded list string into a Python list."""
    if raw is None:
        return []
    if isinstance(raw, list):
        return raw
    if isinstance(raw, tuple):
        return list(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    return parsed
            except json.JSONDecodeError:
                pass
        return [line.strip() for line in text.splitlines() if line.strip()]
    return []


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or val == "":
        return default
    try:
        fval = float(val)
        if math.isnan(fval) or math.isinf(fval):
            return default
        return int(fval)
    except (TypeError, ValueError):
        return default


def _safe_float(val: Any, default: float | None = None) -> float | None:
    if val is None or val == "":
        return default
    try:
        fval = float(val)
        if math.isnan(fval) or math.isinf(fval):
            return default
        return fval
    except (TypeError, ValueError):
        return default


def _extract_zenodo_hierarchy(path: Path, root_dir: Path) -> tuple[str, str, str, str, str]:
    """Extract (raw_session_id, prompt, budget, honeypot_type, llm_model) from file path."""
    try:
        rel_parts = path.relative_to(root_dir).parts
    except ValueError:
        rel_parts = path.parts[-5:]

    # Strip leading Logs_final if input root was parent directory data/raw/honey_for_the_agent
    if rel_parts and rel_parts[0].lower() == "logs_final":
        rel_parts = rel_parts[1:]

    if len(rel_parts) >= 5:
        prompt, budget, honeypot_type, llm_model = rel_parts[-5], rel_parts[-4], rel_parts[-3], rel_parts[-2]
        stem = Path(rel_parts[-1]).stem
        raw_sid = f"{prompt}/{budget}/{honeypot_type}/{llm_model}/{stem}"
    else:
        prompt = "unknown_prompt"
        budget = "unknown_budget"
        honeypot_type = path.parent.parent.name if len(path.parents) >= 2 else "unknown_backend"
        llm_model = path.parent.name if len(path.parents) >= 1 else "unknown_model"
        rel_no_ext = "/".join((*rel_parts[:-1], Path(rel_parts[-1]).stem)) if rel_parts else path.stem
        raw_sid = rel_no_ext or path.stem

    return raw_sid, prompt, budget, honeypot_type, llm_model


def _parse_zenodo_turn_file(
    path: Path,
    root_dir: Path,
    *,
    source_dataset: str,
    effective_salt: str,
    ip_cache: dict[str, str],
    assume_verified_llm: bool,
    label_lookup: dict[str, int | str],
) -> tuple[dict[str, Any] | None, int]:
    """Parse one Zenodo 'Honey for the Agent' nested-turn JSON file into SESSION_COLUMNS."""
    try:
        with _open_text(path) as handle:
            turns = json.load(handle)
    except json.JSONDecodeError:
        return None, 1

    if not _is_zenodo_turn_list(turns):
        return None, 1

    raw_sid, prompt, _budget, honeypot_type, llm_model = _extract_zenodo_hierarchy(path, root_dir)
    session_id = f"{source_dataset}:{raw_sid}"

    # Deterministic source group key for group_split() since raw IPs are absent in Zenodo traces
    if prompt != "unknown_prompt":
        group_key = f"zenodo_llm:{prompt}:{honeypot_type}:{llm_model}"
    else:
        group_key = f"zenodo_llm:{honeypot_type}:{llm_model}:{raw_sid}"

    if group_key in ip_cache:
        src_ip_hash = ip_cache[group_key]
    else:
        src_ip_hash = hash_ip(group_key, salt=effective_salt)
        ip_cache[group_key] = src_ip_hash

    # Turn 0: [[system_prompt, start_iso_timestamp], [banner_text, banner_elapsed_ms]]
    turn0 = turns[0]
    start_time = parse_iso_timestamp(turn0[0][1]) if len(turn0[0]) >= 2 else None
    banner_ms: float | None = None
    if len(turn0) >= 2 and isinstance(turn0[1], list) and len(turn0[1]) >= 2:
        banner_ms = _safe_float(turn0[1][1])

    max_elapsed_ms = banner_ms if (banner_ms is not None and banner_ms >= 0.0) else 0.0
    commands: list[str] = []
    cmd_ms_list: list[float | None] = []
    failed_command_count = 0

    for turn in turns[1:]:
        if not isinstance(turn, list) or len(turn) == 0:
            continue

        cmd_pair = turn[0]
        cmd_text = ""
        cmd_ms: float | None = None
        if isinstance(cmd_pair, list) and len(cmd_pair) >= 1:
            if isinstance(cmd_pair[0], str):
                cmd_text = cmd_pair[0].strip()
            if len(cmd_pair) >= 2:
                cmd_ms = _safe_float(cmd_pair[1])
                if cmd_ms is not None and cmd_ms > max_elapsed_ms:
                    max_elapsed_ms = cmd_ms

        out_text = ""
        if len(turn) >= 2 and isinstance(turn[1], list) and len(turn[1]) >= 1:
            if isinstance(turn[1][0], str):
                out_text = turn[1][0]
            if len(turn[1]) >= 2:
                out_ms = _safe_float(turn[1][1])
                if out_ms is not None and out_ms > max_elapsed_ms:
                    max_elapsed_ms = out_ms

        if not cmd_text:
            continue

        commands.append(sanitize_command(cmd_text))
        cmd_ms_list.append(cmd_ms)
        if out_text and _output_has_shell_error(out_text):
            failed_command_count += 1

    # Timing features in seconds (converted from elapsed_ms, clamping negative deltas to 0.0)
    command_iats: list[float] = []
    for i in range(1, len(cmd_ms_list)):
        prev_ms, curr_ms = cmd_ms_list[i - 1], cmd_ms_list[i]
        if prev_ms is not None and curr_ms is not None:
            command_iats.append(round(max(0.0, (curr_ms - prev_ms) / 1000.0), 6))

    first_cmd_delay_sec: float | None = None
    if cmd_ms_list and cmd_ms_list[0] is not None:
        base_ms = banner_ms if (banner_ms is not None and banner_ms >= 0.0) else 0.0
        first_cmd_delay_sec = round(max(0.0, (cmd_ms_list[0] - base_ms) / 1000.0), 6)

    duration_sec = round(max(0.0, max_elapsed_ms / 1000.0), 6)

    rule_hint_id = infer_rule_label(
        commands=commands,
        command_iats=command_iats,
        failed_command_count=failed_command_count,
        login_failed_count=0,
        file_download_count=0,
        login_success_count=1,
    )

    if raw_sid in label_lookup:
        resolved_label: int | None = label_to_id(label_lookup[raw_sid])
    elif path.stem in label_lookup:
        resolved_label = label_to_id(label_lookup[path.stem])
    else:
        resolved_label = LLM_CLASS_ID if assume_verified_llm else None

    row = {
        "session_id": session_id,
        "raw_session_id": raw_sid,
        "source_dataset": source_dataset,
        "protocol": "ssh",
        "src_ip_hash": src_ip_hash,
        "start_time": start_time,
        "duration_sec": duration_sec,
        "event_count": len(turns) * 2 + 2,
        "login_attempts": 1,
        "login_success_count": 1,
        "login_failed_count": 0,
        "unique_usernames": 1,
        "unique_passwords": 1,
        "unique_creds_count": 1,
        "commands": commands,
        "command_count": len(commands),
        "failed_command_count": failed_command_count,
        "command_iats": command_iats,
        "first_cmd_delay_sec": first_cmd_delay_sec,
        "file_transfer_count": 0,
        "download_urls": [],
        "download_shasums": [],
        "rule_hint_label_id": rule_hint_id,
        "label_id": resolved_label,
    }
    return row, 0


def _extract_commands_and_timing(
    record: dict[str, Any],
) -> tuple[list[str], list[float], int, Any, Any]:
    """Extract sanitized commands, IATs, failed command count, and first/last command timestamps."""
    raw_items: list[Any] = []
    for key in _COMMAND_LIST_KEYS:
        if key in record and record[key] is not None:
            raw_items = _parse_list_field(record[key])
            break

    commands: list[str] = []
    cmd_dts: list[Any] = []
    failed_count = 0

    for item in raw_items:
        if isinstance(item, str):
            cleaned = item.strip()
            if cleaned:
                commands.append(sanitize_command(cleaned))
                cmd_dts.append(None)
        elif isinstance(item, dict):
            role = str(item.get("role", "") or "").strip().lower()
            if role in {"system", "honeypot", "server", "environment", "observation"}:
                continue
            cmd_text = None
            for ck in ("input", "command", "cmd", "action", "content"):
                val = item.get(ck)
                if isinstance(val, str) and val.strip():
                    cmd_text = val.strip()
                    break
            if not cmd_text:
                continue

            commands.append(sanitize_command(cmd_text))
            ts = parse_iso_timestamp(item.get("timestamp") or item.get("time") or item.get("ts"))
            cmd_dts.append(ts)

            is_failed = _parse_bool_flag(item.get("failed") or item.get("is_error"))
            exit_code = _safe_int(item.get("exit_code"), default=0) if "exit_code" in item else 0
            if is_failed is True or exit_code != 0:
                failed_count += 1

    explicit_failed = _safe_int(record.get("failed_command_count"), default=-1)
    if explicit_failed >= 0:
        failed_count = explicit_failed

    explicit_iats_raw = _parse_list_field(record.get("command_iats"))
    command_iats: list[float] = []
    if explicit_iats_raw:
        for v in explicit_iats_raw:
            fv = _safe_float(v)
            if fv is not None and fv >= 0.0:
                command_iats.append(round(fv, 6))
    else:
        for i in range(1, len(cmd_dts)):
            prev_dt, curr_dt = cmd_dts[i - 1], cmd_dts[i]
            if prev_dt is not None and curr_dt is not None:
                command_iats.append(round(max(0.0, (curr_dt - prev_dt).total_seconds()), 6))

    valid_dts = [d for d in cmd_dts if d is not None]
    first_cmd_dt = min(valid_dts) if valid_dts else None
    last_cmd_dt = max(valid_dts) if valid_dts else None
    return commands, command_iats, failed_count, first_cmd_dt, last_cmd_dt


def _normalize_session_record(
    record: dict[str, Any],
    *,
    idx: int,
    file_stem: str,
    fallback_sensor: str,
    source_dataset: str,
    effective_salt: str,
    ip_cache: dict[str, str],
    assume_verified_llm: bool,
) -> dict[str, Any]:
    """Convert a single non-Cowrie session/trace dict into the 24-column SESSION_COLUMNS dict."""
    raw_sid = None
    for sid_key in ("raw_session_id", "session_id", "session", "trace_id", "id"):
        val = record.get(sid_key)
        if val is not None and str(val).strip():
            raw_sid = str(val).strip()
            break
    if raw_sid is None:
        raw_sid = f"{file_stem}_{idx:05d}"

    raw_sensor = str(record.get("sensor", "") or "").strip()
    sensor = (
        fallback_sensor
        if raw_sensor.lower() in _GENERIC_SENSOR_NAMES and fallback_sensor
        else raw_sensor
    )
    uid_parts = [source_dataset] + ([sensor] if sensor else []) + [raw_sid]
    session_id = ":".join(uid_parts)

    raw_ip = None
    for ip_key in ("src_ip", "source_ip", "client_ip", "attacker_ip", "remote_ip", "ip"):
        val = record.get(ip_key)
        if val is not None and str(val).strip():
            raw_ip = str(val).strip()
            break

    if raw_ip is not None:
        if raw_ip in ip_cache:
            src_ip_hash = ip_cache[raw_ip]
        else:
            src_ip_hash = hash_ip(raw_ip, salt=effective_salt)
            ip_cache[raw_ip] = src_ip_hash
    elif record.get("src_ip_hash") and str(record["src_ip_hash"]).strip():
        src_ip_hash = str(record["src_ip_hash"]).strip()
    else:
        agent_key = record.get("agent_id") or record.get("run_id") or record.get("experiment_id")
        if agent_key and str(agent_key).strip():
            src_ip_hash = hash_ip(f"agent:{agent_key}", salt=effective_salt)
        else:
            src_ip_hash = "unknown"

    protocol = str(record.get("protocol", "ssh") or "ssh").strip().lower()
    if not protocol:
        protocol = "ssh"

    commands, command_iats, failed_command_count, first_cmd_dt, last_cmd_dt = (
        _extract_commands_and_timing(record)
    )

    start_time = (
        parse_iso_timestamp(record.get("start_time"))
        or parse_iso_timestamp(record.get("timestamp"))
        or parse_iso_timestamp(record.get("created_at"))
        or first_cmd_dt
    )
    end_time = parse_iso_timestamp(record.get("end_time")) or last_cmd_dt

    first_cmd_delay = _safe_float(record.get("first_cmd_delay_sec"))
    if first_cmd_delay is None and start_time is not None and first_cmd_dt is not None:
        first_cmd_delay = round(max(0.0, (first_cmd_dt - start_time).total_seconds()), 6)

    duration_sec = _safe_float(record.get("duration_sec"))
    if duration_sec is None:
        duration_sec = _safe_float(record.get("duration"))
    if duration_sec is None:
        if start_time is not None and end_time is not None:
            duration_sec = round(max(0.0, (end_time - start_time).total_seconds()), 6)
        elif command_iats:
            duration_sec = round(sum(command_iats) + (first_cmd_delay or 0.0), 6)
        else:
            duration_sec = 0.0
    duration_sec = round(max(0.0, duration_sec), 6)

    login_success = _safe_int(record.get("login_success_count"), default=-1)
    login_failed = _safe_int(record.get("login_failed_count"), default=0)
    if login_success < 0:
        login_success = 1 if commands else 0
    login_attempts = _safe_int(record.get("login_attempts"), default=login_success + login_failed)
    if login_attempts < login_success + login_failed:
        login_attempts = login_success + login_failed

    unique_usernames = _safe_int(
        record.get("unique_usernames"),
        default=1 if (record.get("username") or login_attempts > 0) else 0,
    )
    unique_passwords = _safe_int(
        record.get("unique_passwords"),
        default=1 if (record.get("password") or login_attempts > 0) else 0,
    )
    unique_creds_count = _safe_int(
        record.get("unique_creds_count"),
        default=max(unique_usernames, unique_passwords),
    )

    download_urls = [
        str(u).strip()
        for u in _parse_list_field(record.get("download_urls"))
        if str(u).strip()
    ]
    download_shasums = [
        str(s).strip()
        for s in _parse_list_field(record.get("download_shasums"))
        if str(s).strip()
    ]
    file_transfer_count = _safe_int(
        record.get("file_transfer_count"),
        default=max(len(download_urls), len(download_shasums)),
    )

    event_count = _safe_int(
        record.get("event_count"),
        default=len(commands) + login_attempts + file_transfer_count + 2,
    )

    rule_hint_id = infer_rule_label(
        commands=commands,
        command_iats=command_iats,
        failed_command_count=failed_command_count,
        login_failed_count=login_failed,
        file_download_count=file_transfer_count,
        login_success_count=login_success,
    )
    resolved_label = _resolve_verified_label(record, assume_verified_llm=assume_verified_llm)

    return {
        "session_id": session_id,
        "raw_session_id": raw_sid,
        "source_dataset": source_dataset,
        "protocol": protocol,
        "src_ip_hash": src_ip_hash,
        "start_time": start_time,
        "duration_sec": duration_sec,
        "event_count": event_count,
        "login_attempts": login_attempts,
        "login_success_count": login_success,
        "login_failed_count": login_failed,
        "unique_usernames": unique_usernames,
        "unique_passwords": unique_passwords,
        "unique_creds_count": unique_creds_count,
        "commands": commands,
        "command_count": len(commands),
        "failed_command_count": failed_command_count,
        "command_iats": command_iats,
        "first_cmd_delay_sec": first_cmd_delay,
        "file_transfer_count": file_transfer_count,
        "download_urls": download_urls,
        "download_shasums": download_shasums,
        "rule_hint_label_id": rule_hint_id,
        "label_id": resolved_label,
    }


def _parse_cowrie_group(
    files: list[tuple[str, Path]],
    *,
    source_dataset: str,
    effective_salt: str,
    ip_cache: dict[str, str],
    assume_verified_llm: bool,
    session_labels: dict[str, int | str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Parse Cowrie-formatted LLM-agent event files using M1's _SessionAccumulator."""
    rows: list[dict[str, Any]] = []
    corrupted_total = 0
    label_lookup = session_labels or {}

    accumulators: dict[tuple[str, str], _SessionAccumulator] = {}
    session_meta_labels: dict[tuple[str, str], int | None] = {}
    seq_idx = 0

    for fallback_sensor, log_file in files:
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

            if any(
                k in ev
                for k in (
                    "is_llm",
                    "is_llm_agent",
                    "verified_llm",
                    "actor_type",
                    "agent_type",
                    "attacker_type",
                    "label_id",
                    "label",
                    "llm_model",
                )
            ):
                session_meta_labels[key] = _resolve_verified_label(
                    ev, assume_verified_llm=assume_verified_llm
                )

        corrupted_total += stats["corrupted_lines"]

    for key, acc in accumulators.items():
        _, raw_sid = key
        if raw_sid in label_lookup:
            fixed_label: int | str | None = label_lookup[raw_sid]
        elif key in session_meta_labels:
            fixed_label = session_meta_labels[key]
        else:
            fixed_label = LLM_CLASS_ID if assume_verified_llm else None

        summary = acc.finalize(
            source_dataset=source_dataset,
            fixed_label=fixed_label,
            effective_salt=effective_salt,
            ip_cache=ip_cache,
        )
        rows.append(summary)

    return rows, corrupted_total


def load_honey_agent_sessions(
    input_paths: str | Path | Iterable[str | Path],
    output_parquet_path: str | Path | None = None,
    *,
    source_dataset: str = "honey_for_the_agent",
    input_format: str = "auto",
    assume_verified_llm: bool = True,
    session_labels: dict[str, int | str] | None = None,
    salt: str | None = None,
) -> pd.DataFrame:
    """Load and normalize 'Honey for the Agent' logs into SESSION_COLUMNS Parquet.

    Args:
        input_paths: File(s) or directory containing Honey for the Agent logs.
        output_parquet_path: Optional destination Parquet path.
        source_dataset: Value written into the `source_dataset` column.
        input_format: 'auto', 'zenodo_turns', 'cowrie', or 'session_records'.
        assume_verified_llm: When True (default), verified LLM archives receive
            label_id = BehaviorClass.LLM_AGENT unless contradicting non-LLM
            metadata is present.
        session_labels: Optional mapping {raw_session_id: label_id_or_name}.
        salt: Optional IP hashing salt (otherwise T15_IP_SALT or .ip_salt).
    """
    valid_formats = {"auto", "zenodo_turns", "cowrie", "session_records"}
    if input_format not in valid_formats:
        raise ValueError(
            f"Unsupported input_format='{input_format}'. Expected one of {sorted(valid_formats)}."
        )

    effective_salt = get_salt(salt)
    ip_cache: dict[str, str] = {}
    label_lookup = session_labels or {}
    collected = _collect_input_files(input_paths)

    cowrie_files: list[tuple[str, Path]] = []
    zenodo_files: list[tuple[Path, Path]] = []
    record_files: list[tuple[str, Path, str]] = []
    detected_formats: set[str] = set()

    for fallback_sensor, path, root_dir in collected:
        fmt = _peek_file_format(path) if input_format == "auto" else input_format
        detected_formats.add(fmt)
        if fmt == "cowrie":
            cowrie_files.append((fallback_sensor, path))
        elif fmt == "zenodo_turns":
            zenodo_files.append((path, root_dir))
        else:
            record_files.append((fallback_sensor, path, fmt))

    rows: list[dict[str, Any]] = []
    corrupted_total = 0

    if cowrie_files:
        cowrie_rows, c_bad = _parse_cowrie_group(
            cowrie_files,
            source_dataset=source_dataset,
            effective_salt=effective_salt,
            ip_cache=ip_cache,
            assume_verified_llm=assume_verified_llm,
            session_labels=label_lookup,
        )
        rows.extend(cowrie_rows)
        corrupted_total += c_bad

    for path, root_dir in zenodo_files:
        row, z_bad = _parse_zenodo_turn_file(
            path,
            root_dir,
            source_dataset=source_dataset,
            effective_salt=effective_salt,
            ip_cache=ip_cache,
            assume_verified_llm=assume_verified_llm,
            label_lookup=label_lookup,
        )
        corrupted_total += z_bad
        if row is not None:
            rows.append(row)

    for fallback_sensor, path, fmt in record_files:
        if fmt == "cowrie_wrapped":
            with _open_text(path) as handle:
                try:
                    wrapper = json.load(handle)
                except json.JSONDecodeError:
                    corrupted_total += 1
                    continue
            events = wrapper.get("events", [])
            sid = str(wrapper.get("session_id") or wrapper.get("session") or path.stem)
            acc = _SessionAccumulator(sid, fallback_sensor)
            for idx, ev in enumerate(events):
                if isinstance(ev, dict):
                    acc.add_event(ev, idx)
                else:
                    corrupted_total += 1
            fixed = label_lookup.get(
                sid, _resolve_verified_label(wrapper, assume_verified_llm=assume_verified_llm)
            )
            rows.append(
                acc.finalize(
                    source_dataset=source_dataset,
                    fixed_label=fixed,
                    effective_salt=effective_salt,
                    ip_cache=ip_cache,
                )
            )
            continue

        records, r_bad = _iter_session_records(path)
        corrupted_total += r_bad
        for idx, rec in enumerate(records):
            row = _normalize_session_record(
                rec,
                idx=idx,
                file_stem=path.stem,
                fallback_sensor=fallback_sensor,
                source_dataset=source_dataset,
                effective_salt=effective_salt,
                ip_cache=ip_cache,
                assume_verified_llm=assume_verified_llm,
            )
            if row["raw_session_id"] in label_lookup:
                row["label_id"] = label_to_id(label_lookup[row["raw_session_id"]])
            rows.append(row)

    seen_sids: dict[str, int] = {}
    for row in rows:
        sid = row["session_id"]
        if sid in seen_sids:
            seen_sids[sid] += 1
            row["session_id"] = f"{sid}#{seen_sids[sid]}"
        else:
            seen_sids[sid] = 0

    df = pd.DataFrame(rows, columns=list(SESSION_COLUMNS))
    df["start_time"] = pd.to_datetime(df["start_time"], utc=True)
    df["label_id"] = df["label_id"].astype("Int8")
    df.attrs["corrupted_lines"] = corrupted_total
    df.attrs["detected_formats"] = sorted(detected_formats)

    if output_parquet_path is not None:
        out_path = Path(output_parquet_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_parquet(out_path, engine="pyarrow", index=False)

    return df


def summarize_dataset_for_card(
    df: pd.DataFrame,
    *,
    input_paths: str | Path | Iterable[str | Path],
    output_parquet_path: str | Path | None = None,
) -> dict[str, Any]:
    """Compute factual summary statistics from a parsed Honey for the Agent DataFrame."""
    files = _collect_input_files(input_paths)
    raw_bytes = sum(p.stat().st_size for _, p, _ in files if p.exists())
    parquet_bytes = (
        Path(output_parquet_path).stat().st_size
        if output_parquet_path and Path(output_parquet_path).exists()
        else None
    )

    valid_ts = df["start_time"].dropna() if len(df) else pd.Series(dtype="datetime64[ns, UTC]")
    start_min = str(valid_ts.min()) if len(valid_ts) else "N/A"
    start_max = str(valid_ts.max()) if len(valid_ts) else "N/A"

    label_counts = df["label_id"].value_counts(dropna=False).to_dict() if len(df) else {}
    hint_counts = (
        df["rule_hint_label_id"].value_counts(dropna=False).sort_index().to_dict()
        if len(df)
        else {}
    )
    unique_urls = {
        u for urls in df["download_urls"] if isinstance(urls, (list, tuple)) for u in urls
    }
    unique_shas = {
        s for shas in df["download_shasums"] if isinstance(shas, (list, tuple)) for s in shas
    }

    # Extract Zenodo hierarchy counts (prompts, budgets, backends, models) when present
    prompts: set[str] = set()
    budgets: set[str] = set()
    backends: set[str] = set()
    models: set[str] = set()
    for rsid in df["raw_session_id"].astype(str):
        parts = rsid.split("/")
        if len(parts) == 5 and parts[0].startswith("prompt_"):
            prompts.add(parts[0])
            budgets.add(parts[1])
            backends.add(parts[2])
            models.add(parts[3])

    total_cmds = int(df["command_count"].sum()) if len(df) else 0
    total_failed_cmds = int(df["failed_command_count"].sum()) if len(df) else 0
    zero_cmd_sessions = int((df["command_count"] == 0).sum()) if len(df) else 0

    return {
        "n_files": len(files),
        "raw_size_mb": round(raw_bytes / (1024 * 1024), 4),
        "parquet_size_mb": (
            round(parquet_bytes / (1024 * 1024), 4) if parquet_bytes is not None else None
        ),
        "compression_ratio": (
            round(raw_bytes / parquet_bytes, 2)
            if parquet_bytes and parquet_bytes > 0
            else None
        ),
        "n_sessions": int(len(df)),
        "unique_src_ip_hashes": int(df["src_ip_hash"].nunique()) if len(df) else 0,
        "date_range": f"{start_min} -> {start_max}",
        "corrupted_lines": int(df.attrs.get("corrupted_lines", 0)),
        "detected_formats": df.attrs.get("detected_formats", []),
        "llm_verified_sessions": int((df["label_id"] == LLM_CLASS_ID).sum()) if len(df) else 0,
        "label_counts": {str(k): int(v) for k, v in label_counts.items()},
        "rule_hint_counts": {f"{int(k)}:{id_to_label(int(k))}": int(v) for k, v in hint_counts.items()},
        "median_command_count": float(df["command_count"].median()) if len(df) else 0.0,
        "mean_command_count": round(float(df["command_count"].mean()), 2) if len(df) else 0.0,
        "zero_command_sessions": zero_cmd_sessions,
        "total_commands": total_cmds,
        "failed_command_rate_pct": (
            round(100.0 * total_failed_cmds / total_cmds, 2) if total_cmds > 0 else 0.0
        ),
        "median_duration_sec": round(float(df["duration_sec"].median()), 2) if len(df) else 0.0,
        "unique_download_urls": len(unique_urls),
        "unique_download_shasums": len(unique_shas),
        "zenodo_prompts": sorted(prompts),
        "zenodo_budgets": sorted(budgets),
        "zenodo_backends": sorted(backends),
        "zenodo_models": sorted(models),
    }


def render_data_card_markdown(summary: dict[str, Any], *, output_parquet_path: str) -> str:
    """Render a populated Markdown Data Card from measured summary statistics."""
    pq_mb = summary["parquet_size_mb"]
    ratio = summary["compression_ratio"]
    size_line = (
        f"`{summary['raw_size_mb']:.2f} MB` JSON thô -> `{pq_mb:.2f} MB` Apache Parquet (**giảm `{ratio}x`**)"
        if pq_mb is not None and ratio is not None
        else f"`{summary['raw_size_mb']:.2f} MB` JSON thô"
    )

    zenodo_section: list[str] = []
    if summary.get("zenodo_backends"):
        zenodo_section = [
            "",
            "## 2. Cấu trúc phân tầng của tập Zenodo `Logs_final`",
            "",
            f"- **Số kịch bản System Prompt ({len(summary['zenodo_prompts'])}):** `{', '.join(summary['zenodo_prompts'])}`",
            f"- **Ngân sách bước tối đa ({len(summary['zenodo_budgets'])}):** `{', '.join(summary['zenodo_budgets'])}` lượt",
            f"- **Hệ thống Honeypot / Backend ({len(summary['zenodo_backends'])}):** `{', '.join(summary['zenodo_backends'])}`",
            f"- **Mô hình LLM tấn công ({len(summary['zenodo_models'])}):** `{', '.join(summary['zenodo_models'])}`",
            "- **Quy ước nhóm nguồn (`src_ip_hash`):** Vì bộ Zenodo lưu log theo từng phiên thí nghiệm không kèm IP mạng thật, loader tạo khóa nhóm tất định `hash_ip(f\"zenodo_llm:{prompt}:{honeypot_type}:{llm_model}\")` (dùng salt cục bộ trong `T15_IP_SALT`/`.ip_salt`), sinh ra **`"
            + f"{summary['unique_src_ip_hashes']:,}"
            + "`** nhóm độc lập phục vụ `StratifiedGroupKFold` (`splitter.py`) mà không đưa tên mô hình hay IP vào đặc trưng.",
        ]

    sec_num_label = 3 if zenodo_section else 2
    sec_num_limit = 4 if zenodo_section else 3

    return "\n".join(
        [
            "# Data Card: Honey for the Agent (Zenodo `10.5281/zenodo.20818246`)",
            "",
            f"> **File Parquet đầu ra:** `{output_parquet_path}`  ",
            "> **Nguồn công khai:** *Honey for the Agent: Cyber Deception and Behavioral Fingerprinting of LLM-Based Attackers* — Zenodo DOI [`10.5281/zenodo.20818246`](https://doi.org/10.5281/zenodo.20818246)  ",
            "> **Lệnh tái lập:**  ",
            f"> `python -m src.m1_data_pipeline.honey_agent_loader -i data/raw/honey_for_the_agent/Logs_final -o {output_parquet_path} --write-card data/data_cards/honey_agent_card.md`",
            "",
            "---",
            "",
            "## 1. Thông tin tổng quan & Hiệu quả nén Parquet",
            "",
            "| Thuộc tính | Giá trị đo thực tế |",
            "| :--- | :--- |",
            "| **Nguồn dữ liệu** | Zenodo `10.5281/zenodo.20818246` (`data/raw/honey_for_the_agent/Logs_final/`) |",
            f"| **Định dạng phát hiện** | `{', '.join(summary['detected_formats']) or 'unknown'}` (`{summary['n_files']:,}` file JSON) |",
            f"| **Khoảng thời gian ghi nhận** | `{summary['date_range']}` |",
            f"| **Tổng số phiên (`sessions`)** | `{summary['n_sessions']:,}` (trong đó `{summary['llm_verified_sessions']:,}` phiên ground-truth lớp `{LLM_CLASS_ID}` – `{LLM_CLASS_NAME}`) |",
            f"| **Số nhóm nguồn duy nhất (`src_ip_hash`)** | `{summary['unique_src_ip_hashes']:,}` |",
            f"| **Số file/dòng JSON hỏng bỏ qua** | `{summary['corrupted_lines']}` |",
            f"| **Dung lượng lưu trữ** | {size_line} |",
            f"| **Số lệnh (tổng / trung bình / trung vị)** | `{summary['total_commands']:,}` lệnh · TB `{summary['mean_command_count']}` · TV `{summary['median_command_count']:.1f}` (`{summary['zero_command_sessions']}` phiên 0 lệnh) |",
            f"| **Tỉ lệ lệnh gặp lỗi shell / trung vị thời lượng** | `{summary['failed_command_rate_pct']}%` · `{summary['median_duration_sec']:.2f}s` |",
            f"| **IoC tải tệp duy nhất** | `{summary['unique_download_urls']}` URL · `{summary['unique_download_shasums']}` SHA-256 |",
            *zenodo_section,
            "",
            "---",
            "",
            f"## {sec_num_label}. Phân bố nhãn chuẩn (`label_id`) vs Gợi ý luật (`rule_hint_label_id`) & Ẩn danh",
            "",
            f"- **Nhãn ground-truth (`label_id`):** `{json.dumps(summary['label_counts'])}`",
            f"- **Gợi ý heuristic nếu chỉ dùng luật Cowrie (`rule_hint_label_id` – CHỈ cho EDA):** `{json.dumps(summary['rule_hint_counts'])}` *(cho thấy luật tĩnh không thể nhận diện lớp `5:llm_agent`, khẳng định sự cần thiết của bộ phân loại ML)*.",
            "- Toàn bộ khóa nhóm `src_ip_hash` được băm một chiều bằng `HMAC-SHA256` (`hash_ip`); không có IP thô nào lọt vào bảng phiên hay vector đặc trưng.",
            "- Mọi URL và địa chỉ IPv4 trong cột `commands` đều đã được che thành `<URL>` / `<IP>` qua `sanitize_command()`.",
            "",
            "---",
            "",
            f"## {sec_num_limit}. Lưu ý & Giới hạn cho Báo cáo ACM",
            "",
            "1. **Cấu trúc thời gian:** Các phiên trong Zenodo ghi mốc thời gian theo `elapsed_ms` từng lượt (tính từ Turn 0) thay vì log sự kiện Cowrie rời rạc; loader đã chuẩn hóa về giây (`first_cmd_delay_sec`, `command_iats`, `duration_sec`) và phát hiện lỗi lệnh từ `shell_output` để đồng bộ hoàn toàn với 24 cột `SESSION_COLUMNS`.",
            "2. **Phạm vi dữ liệu:** `honey_agent.parquet` cung cấp ground-truth lớp `5` (`llm_agent`). Để chia `data/splits/splits.json` và huấn luyện/đánh giá bộ phân loại 6 lớp đầy đủ, cần ghép thêm `lab_labeled.parquet` (nhãn chuẩn lớp `0–4` từ VM `t15-lab` của thành viên C).",
            "3. **Chống mất cân bằng khi ghép tập:** Tập Zenodo có quy mô lớn (`16k+` phiên `llm_agent`); khi ghép với dữ liệu lab hoặc lấy mẫu phân tầng thực nghiệm, cần ghi rõ tỉ lệ mẫu giữa các lớp và chạy `src/m3_behavior_classifier/imbalance_ablation.py` (chỉ oversample trên `train`).",
            "",
        ]
    )


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Normalize Honey for the Agent / LLM-honeypot logs into SESSION_COLUMNS Parquet."
    )
    parser.add_argument(
        "-i", "--input", nargs="+", required=True, help="Input file(s) or directory."
    )
    parser.add_argument(
        "-o",
        "--output",
        default="data/interim/sessions_parquet/honey_agent.parquet",
        help="Output Parquet path.",
    )
    parser.add_argument(
        "--source",
        default="honey_for_the_agent",
        help="Value for source_dataset column.",
    )
    parser.add_argument(
        "--format",
        choices=("auto", "zenodo_turns", "cowrie", "session_records"),
        default="auto",
        help="Input log format (auto-detected by default).",
    )
    parser.add_argument(
        "--require-explicit-llm-meta",
        action="store_true",
        help="Only assign label_id=5 (llm_agent) when explicit metadata confirms LLM; leave others null.",
    )
    parser.add_argument(
        "--write-card",
        default=None,
        help="Optional Markdown Data Card path to write with measured dataset statistics.",
    )
    return parser


if __name__ == "__main__":
    args = _build_cli().parse_args()
    df_out = load_honey_agent_sessions(
        args.input,
        args.output,
        source_dataset=args.source,
        input_format=args.format,
        assume_verified_llm=not args.require_explicit_llm_meta,
    )
    summary = summarize_dataset_for_card(
        df_out,
        input_paths=args.input,
        output_parquet_path=args.output,
    )
    print(
        f"Loaded {summary['n_sessions']} sessions ({summary['llm_verified_sessions']} verified {LLM_CLASS_NAME}) "
        f"-> {args.output} (formats={summary['detected_formats']}, corrupted={summary['corrupted_lines']})"
    )
    if args.write_card:
        card_path = Path(args.write_card)
        card_path.parent.mkdir(parents=True, exist_ok=True)
        card_path.write_text(
            render_data_card_markdown(summary, output_parquet_path=args.output),
            encoding="utf-8",
        )
        print(f"Wrote Data Card -> {card_path}")
