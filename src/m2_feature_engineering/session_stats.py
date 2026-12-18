"""Numeric session, timing, and authentication statistics (SP1b).

Produces 20 deterministic float64 features per session with zero NaNs or Infs.
Never reads or exposes source IP / IP hash fields.
"""

from __future__ import annotations

import math
from typing import Any

import numpy as np
import pandas as pd

SESSION_STAT_SPECS: tuple[tuple[str, str], ...] = (
    (
        "active_duration_sec",
        "Active interaction span in seconds (excludes post-command idle TCP timeout for live sandbox parity)",
    ),
    ("command_count", "Number of shell commands entered (cowrie.command.input)"),
    ("cmd_rate_per_sec", "Active command throughput: command_count / max(active_duration_sec, 0.1)"),
    ("failed_command_count", "Number of unrecognized commands (cowrie.command.failed)"),
    ("failed_cmd_ratio", "Fraction of failed commands: failed_command_count / max(command_count, 1)"),
    ("iat_mean", "Mean inter-arrival time (seconds) between consecutive commands"),
    ("iat_std", "Population std of command inter-arrival times (seconds)"),
    ("iat_min", "Minimum command inter-arrival time (seconds)"),
    ("iat_max", "Maximum command inter-arrival time (seconds)"),
    ("iat_cv", "Coefficient of variation of command IATs: iat_std / (iat_mean + 1e-6)"),
    ("first_cmd_delay_sec", "Seconds from first successful login to first command (0 if none)"),
    ("has_first_cmd_delay", "1.0 if first_cmd_delay_sec was observed, else 0.0"),
    ("login_attempts", "Total login attempts (success + failed)"),
    ("login_success_count", "Number of successful login events"),
    ("login_failed_count", "Number of failed login events"),
    ("login_fail_ratio", "Failed login ratio: login_failed_count / max(login_attempts, 1)"),
    ("unique_usernames", "Distinct usernames attempted in the session"),
    ("unique_passwords", "Distinct passwords attempted in the session"),
    ("unique_creds_count", "Distinct (username, password) pairs attempted"),
    ("file_transfer_count", "Number of file download/upload events captured"),
)

SESSION_STAT_NAMES: tuple[str, ...] = tuple(name for name, _ in SESSION_STAT_SPECS)
SESSION_STAT_DESCRIPTIONS: dict[str, str] = dict(SESSION_STAT_SPECS)


def _safe_nonneg_float(value: Any) -> float:
    if value is None:
        return 0.0
    try:
        val = float(value)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(val) or math.isinf(val) or val < 0.0:
        return 0.0
    return val


def _compute_iat_metrics(iats: Any) -> tuple[float, float, float, float, float]:
    """Return (mean, std, min, max, cv) for a sequence of command IATs."""
    if iats is None or len(iats) == 0:
        return 0.0, 0.0, 0.0, 0.0, 0.0

    arr = np.asarray(iats, dtype=np.float64)
    if arr.size == 0:
        return 0.0, 0.0, 0.0, 0.0, 0.0

    arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
    arr = np.maximum(arr, 0.0)

    mean_v = float(arr.mean())
    min_v = float(arr.min())
    max_v = float(arr.max())
    if arr.size >= 2:
        std_v = float(arr.std(ddof=0))
        cv_v = std_v / (mean_v + 1e-6)
    else:
        std_v = 0.0
        cv_v = 0.0
    return mean_v, std_v, min_v, max_v, cv_v


def _compute_active_duration(
    raw_duration: float,
    cmd_count: float,
    first_delay: float,
    iats: Any,
) -> float:
    """Compute online-consistent active session span without idle TCP timeout tail."""
    if cmd_count > 0:
        iat_sum = float(np.sum(np.maximum(np.nan_to_num(np.asarray(iats, dtype=np.float64)), 0.0))) if (iats is not None and len(iats) > 0) else 0.0
        return first_delay + iat_sum
    # For 0-command sessions (scan / failed auth), clamp hung sockets at 60s
    return min(raw_duration, 60.0)


def extract_session_stats_single(session: dict[str, Any]) -> np.ndarray:
    """Compute a (1, 20) float64 feature vector for a single session dict."""
    raw_duration = _safe_nonneg_float(session.get("duration_sec"))
    raw_cmd_count = session.get("command_count")
    if raw_cmd_count is None:
        cmds_val = session.get("commands")
        raw_cmd_count = len(cmds_val) if cmds_val is not None else 0
    cmd_count = _safe_nonneg_float(raw_cmd_count)
    failed_cmds = _safe_nonneg_float(session.get("failed_command_count"))

    iats_val = session.get("command_iats")
    iat_mean, iat_std, iat_min, iat_max, iat_cv = _compute_iat_metrics(iats_val)

    raw_delay = session.get("first_cmd_delay_sec")
    if raw_delay is None or (isinstance(raw_delay, float) and math.isnan(raw_delay)):
        first_delay = 0.0
        has_delay = 0.0
    else:
        try:
            delay_val = float(raw_delay)
            if math.isnan(delay_val) or math.isinf(delay_val):
                first_delay, has_delay = 0.0, 0.0
            else:
                first_delay = max(0.0, delay_val)
                has_delay = 1.0
        except (TypeError, ValueError):
            first_delay, has_delay = 0.0, 0.0

    active_duration = _compute_active_duration(raw_duration, cmd_count, first_delay, iats_val)
    cmd_rate = cmd_count / max(active_duration, 0.1)
    failed_ratio = failed_cmds / max(cmd_count, 1.0)

    login_succ = _safe_nonneg_float(session.get("login_success_count"))
    login_fail = _safe_nonneg_float(session.get("login_failed_count"))
    login_att = _safe_nonneg_float(session.get("login_attempts", login_succ + login_fail))
    login_fail_ratio = login_fail / max(login_att, 1.0)

    u_users = _safe_nonneg_float(session.get("unique_usernames"))
    u_pwds = _safe_nonneg_float(session.get("unique_passwords"))
    u_creds = _safe_nonneg_float(session.get("unique_creds_count"))
    file_transfers = _safe_nonneg_float(
        session.get("file_transfer_count", session.get("file_download_count", 0))
    )

    row = np.array(
        [
            active_duration,
            cmd_count,
            cmd_rate,
            failed_cmds,
            failed_ratio,
            iat_mean,
            iat_std,
            iat_min,
            iat_max,
            iat_cv,
            first_delay,
            has_delay,
            login_att,
            login_succ,
            login_fail,
            login_fail_ratio,
            u_users,
            u_pwds,
            u_creds,
            file_transfers,
        ],
        dtype=np.float64,
    )
    return row.reshape(1, -1)


def extract_session_stats_df(df: pd.DataFrame) -> np.ndarray:
    """Compute an (N, 20) float64 matrix of numeric stats from a sessions DataFrame."""
    n = len(df)
    if n == 0:
        return np.zeros((0, len(SESSION_STAT_NAMES)), dtype=np.float64)

    def _col(name: str, fallback: str | None = None) -> np.ndarray:
        if name in df.columns:
            arr = pd.to_numeric(df[name], errors="coerce").to_numpy(dtype=np.float64)
        elif fallback and fallback in df.columns:
            arr = pd.to_numeric(df[fallback], errors="coerce").to_numpy(dtype=np.float64)
        else:
            return np.zeros(n, dtype=np.float64)
        arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
        return np.maximum(arr, 0.0)

    raw_duration = _col("duration_sec")
    if "command_count" in df.columns:
        cmd_count = _col("command_count")
    elif "commands" in df.columns:
        cmd_count = np.array([len(x) if x is not None else 0 for x in df["commands"]], dtype=np.float64)
    else:
        cmd_count = np.zeros(n, dtype=np.float64)

    failed_cmds = _col("failed_command_count")
    failed_ratio = failed_cmds / np.maximum(cmd_count, 1.0)

    iat_mean = np.zeros(n, dtype=np.float64)
    iat_std = np.zeros(n, dtype=np.float64)
    iat_min = np.zeros(n, dtype=np.float64)
    iat_max = np.zeros(n, dtype=np.float64)
    iat_cv = np.zeros(n, dtype=np.float64)
    iat_sums = np.zeros(n, dtype=np.float64)

    if "command_iats" in df.columns:
        for i, iats in enumerate(df["command_iats"]):
            if iats is not None and len(iats) > 0:
                m, s, mn, mx, cv = _compute_iat_metrics(iats)
                iat_mean[i] = m
                iat_std[i] = s
                iat_min[i] = mn
                iat_max[i] = mx
                iat_cv[i] = cv
                iat_sums[i] = m * len(iats)

    if "first_cmd_delay_sec" in df.columns:
        raw_delay_series = pd.to_numeric(df["first_cmd_delay_sec"], errors="coerce").to_numpy(
            dtype=np.float64
        )
        valid_mask = np.isfinite(raw_delay_series)
        has_delay = valid_mask.astype(np.float64)
        first_delay = np.where(valid_mask, np.maximum(raw_delay_series, 0.0), 0.0)
    else:
        first_delay = np.zeros(n, dtype=np.float64)
        has_delay = np.zeros(n, dtype=np.float64)

    active_duration = np.where(
        cmd_count > 0,
        first_delay + iat_sums,
        np.minimum(raw_duration, 60.0),
    )
    cmd_rate = cmd_count / np.maximum(active_duration, 0.1)

    login_succ = _col("login_success_count")
    login_fail = _col("login_failed_count")
    if "login_attempts" in df.columns:
        login_att = _col("login_attempts")
    else:
        login_att = login_succ + login_fail
    login_fail_ratio = login_fail / np.maximum(login_att, 1.0)

    u_users = _col("unique_usernames")
    u_pwds = _col("unique_passwords")
    u_creds = _col("unique_creds_count")
    file_transfers = _col("file_transfer_count", fallback="file_download_count")

    return np.column_stack(
        [
            active_duration,
            cmd_count,
            cmd_rate,
            failed_cmds,
            failed_ratio,
            iat_mean,
            iat_std,
            iat_min,
            iat_max,
            iat_cv,
            first_delay,
            has_delay,
            login_att,
            login_succ,
            login_fail,
            login_fail_ratio,
            u_users,
            u_pwds,
            u_creds,
            file_transfers,
        ]
    )
