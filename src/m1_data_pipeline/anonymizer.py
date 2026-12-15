"""Anonymization helpers for Module 1 (SP1).

- hash_ip: salted HMAC-SHA256 of the source IP (same IP -> same hash, for group split).
- sanitize_command: masks URLs and IPv4 addresses inside shell commands so the
  feature step cannot memorize attacker infrastructure.

The salt is NOT stored in the source code. Lookup order:
  1. salt argument
  2. env var T15_IP_SALT
  3. local file <project>/.ip_salt (auto-created, git-ignored)
Share the same salt privately inside the team if you parse the same raw logs
on different machines and need matching hashes.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from pathlib import Path

SALT_ENV_VAR = "T15_IP_SALT"
SALT_FILE = Path(__file__).resolve().parents[2] / ".ip_salt"

_URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s'\";|&<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def get_salt(salt: str | None = None) -> str:
    """Return the salt to use (argument > env var > local .ip_salt file)."""
    if salt:
        return salt
    env_salt = os.environ.get(SALT_ENV_VAR)
    if env_salt:
        return env_salt
    if SALT_FILE.exists():
        stored = SALT_FILE.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    new_salt = secrets.token_hex(16)
    SALT_FILE.write_text(new_salt, encoding="utf-8")
    return new_salt


def hash_ip(ip: str | None, salt: str | None = None, length: int = 16) -> str:
    """Return a deterministic salted hash for an IP, or 'unknown' if missing."""
    if ip is None:
        return "unknown"
    cleaned = str(ip).strip()
    if not cleaned:
        return "unknown"

    digest = hmac.new(
        get_salt(salt).encode("utf-8"),
        cleaned.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest[:length]


def sanitize_command(command: str) -> str:
    """Replace URLs with <URL> and bare IPv4 addresses with <IP>."""
    masked = _URL_RE.sub("<URL>", command)
    return _IPV4_RE.sub("<IP>", masked)
