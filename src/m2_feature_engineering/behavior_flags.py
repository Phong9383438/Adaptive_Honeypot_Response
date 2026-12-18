"""Binary behavioral flags extracted from session commands and protocol (SP1b).

Flags are evaluated on sanitized commands BEFORE arguments are stripped so
patterns like 'chmod +x', '/etc/passwd', and 'authorized_keys' are preserved.
"""

from __future__ import annotations

import re
from typing import Any

import numpy as np
import pandas as pd

BEHAVIOR_FLAG_SPECS: tuple[tuple[str, str], ...] = (
    ("has_download_cmd", "Uses network payload download tools (wget, curl -O/|sh, tftp, ftpget)"),
    ("has_chmod_or_exec", "Makes files executable or runs scripts (chmod +x/777, ./, sh, bash, perl)"),
    ("has_sensitive_access", "Reads/touches sensitive files (/etc/passwd, /etc/shadow, .ssh, sudoers)"),
    ("has_recon_cmd", "Runs system/network discovery commands (uname, cpuinfo, ifconfig, whoami, ps)"),
    ("has_persistence_or_cleanup", "Modifies SSH keys/passwords/cron or wipes logs/history"),
    ("has_interactive_nav", "Uses interactive navigation/inspection commands (ls, cd, pwd, cat, nano, vi)"),
    ("is_telnet", "1.0 if session protocol is Telnet, 0.0 otherwise"),
)

BEHAVIOR_FLAG_NAMES: tuple[str, ...] = tuple(name for name, _ in BEHAVIOR_FLAG_SPECS)
BEHAVIOR_FLAG_DESCRIPTIONS: dict[str, str] = dict(BEHAVIOR_FLAG_SPECS)

_DOWNLOAD_RE = re.compile(
    r"\b(wget|tftp|ftpget|busybox\s+wget)\b"
    r"|\bcurl\b[^\n]*(\s-[a-zA-Z]*[oO]\b|\|\s*(ba)?sh\b)",
    re.IGNORECASE,
)
_CHMOD_EXEC_RE = re.compile(
    r"chmod\s+(\+x|[0-7]{3,4})\b|(?:\s|^|[;|&])\./[^\s]+|\b(sh|bash|perl|python3?)\s+[^\s-]",
    re.IGNORECASE,
)
_SENSITIVE_RE = re.compile(
    r"/etc/(passwd|shadow|sudoers|group)\b|\.ssh\b|authorized_keys\b|id_rsa\b",
    re.IGNORECASE,
)
_RECON_RE = re.compile(
    r"\b(uname|lscpu|lsb_release|ifconfig|whoami|id|ps|netstat|ss|arp|nproc|free|df)\b"
    r"|/proc/(cpuinfo|meminfo|version|net)\b|/etc/\*release\*|/etc/os-release\b",
    re.IGNORECASE,
)
_PERSIST_CLEAN_RE = re.compile(
    r"\b(chpasswd|useradd|adduser|crontab|chattr)\b|authorized_keys\b"
    r"|history\s+-c\b|unset\s+histfile\b|rm\s+-rf\b|/var/log\b",
    re.IGNORECASE,
)
_INTERACTIVE_NAV_RE = re.compile(
    r"(?:^|[;|&]\s*)(ls|cd|pwd|cat|grep|find|less|more|head|tail|nano|vi|vim|clear|exit)\b",
    re.IGNORECASE | re.MULTILINE,
)


def _flags_from_commands_and_proto(commands: Any, protocol: Any) -> list[float]:
    is_telnet = 1.0 if str(protocol or "").strip().lower() == "telnet" else 0.0
    if commands is None or len(commands) == 0:
        return [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, is_telnet]

    joined = "\n".join(str(c) for c in commands if c)
    if not joined:
        return [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, is_telnet]

    return [
        1.0 if _DOWNLOAD_RE.search(joined) else 0.0,
        1.0 if _CHMOD_EXEC_RE.search(joined) else 0.0,
        1.0 if _SENSITIVE_RE.search(joined) else 0.0,
        1.0 if _RECON_RE.search(joined) else 0.0,
        1.0 if _PERSIST_CLEAN_RE.search(joined) else 0.0,
        1.0 if _INTERACTIVE_NAV_RE.search(joined) else 0.0,
        is_telnet,
    ]


def extract_behavior_flags_single(session: dict[str, Any]) -> np.ndarray:
    """Return a (1, 7) float64 binary flag vector for a single session dict."""
    row = _flags_from_commands_and_proto(session.get("commands"), session.get("protocol"))
    return np.asarray(row, dtype=np.float64).reshape(1, -1)


def extract_behavior_flags_df(df: pd.DataFrame) -> np.ndarray:
    """Return an (N, 7) float64 binary flag matrix for a sessions DataFrame."""
    n = len(df)
    if n == 0:
        return np.zeros((0, len(BEHAVIOR_FLAG_NAMES)), dtype=np.float64)

    cmds_series = df["commands"] if "commands" in df.columns else [None] * n
    proto_series = df["protocol"] if "protocol" in df.columns else ["unknown"] * n

    rows = [
        _flags_from_commands_and_proto(cmds, proto)
        for cmds, proto in zip(cmds_series, proto_series)
    ]
    return np.asarray(rows, dtype=np.float64)
