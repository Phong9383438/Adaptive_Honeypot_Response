"""Shell command normalization and TF-IDF n-gram extraction (SP1b).

Splits compound shell lines (;, &&, ||, |) and strips noisy arguments so
TF-IDF captures command sequence structure rather than specific filenames.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any, Iterable

import numpy as np
from scipy import sparse
from sklearn.feature_extraction.text import TfidfVectorizer

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_VALID_CMD_TOKEN_RE = re.compile(r"^/?[a-z0-9][a-z0-9_.-]*$")
_LEADING_WRAP_CHARS = " \t\r()\"'`$"
_WRAPPER_CMDS = {"sudo", "nohup", "time", "env", "nice", "timeout"}
_WRAPPER_FLAGS_WITH_ARG = {"-u", "-g", "-h", "-p", "-r", "-t", "-c", "-n", "--user", "--group"}
_LOCAL_EXEC_PREFIXES = ("./", "../", "/tmp/", "/var/tmp/", "/dev/shm/", "/var/run/")
_SYS_BIN_DIRS = {"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"}


def _split_shell_clauses(text: str) -> list[str]:
    """Split a shell command line on ;, |, ||, &&, and newlines outside quotes."""
    clauses: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue

        if ch == "\\" and not in_single:
            escaped = True
            buf.append(ch)
            i += 1
            continue

        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue

        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if text.startswith("&&", i) or text.startswith("||", i):
                clauses.append("".join(buf))
                buf.clear()
                i += 2
                continue
            if ch in ";|\n":
                clauses.append("".join(buf))
                buf.clear()
                i += 1
                continue

        buf.append(ch)
        i += 1

    if buf:
        clauses.append("".join(buf))
    return clauses


def _extract_subcommand_tokens(subcmd: str) -> list[str]:
    """Extract normalized base command token(s) from one elementary shell clause."""
    cleaned = subcmd.strip(_LEADING_WRAP_CHARS)
    if not cleaned:
        return []

    parts = cleaned.split()
    out: list[str] = []
    idx = 0

    while idx < len(parts):
        tok = parts[idx].strip(_LEADING_WRAP_CHARS)
        if not tok:
            idx += 1
            continue

        # Skip leading KEY=VALUE assignments
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue

        low = tok.lower()

        # Keep wrapper token (like sudo) and continue to grab the wrapped command
        if low in _WRAPPER_CMDS:
            out.append(low)
            idx += 1
            # Skip wrapper flags such as sudo -u root or nice -n 10
            while idx < len(parts) and parts[idx].startswith("-"):
                flag_tok = parts[idx].lower()
                idx += 1
                if flag_tok in _WRAPPER_FLAGS_WITH_ARG and idx < len(parts):
                    idx += 1
            continue

        # Local script/binary execution (e.g., ./dropper.sh, /tmp/bot)
        if low.startswith(_LOCAL_EXEC_PREFIXES):
            out.append("exec_local")
            break

        # Strip standard system binary paths (/usr/bin/wget -> wget), keep router paths (/ip)
        if "/" in low and not low.startswith("<"):
            parent = posixpath.dirname(low)
            base = posixpath.basename(low)
            if parent in _SYS_BIN_DIRS and base:
                low = base
            elif base and parent not in ("", "/"):
                low = "exec_local"

        # Clean trailing redirections attached without spaces (e.g., echo>file)
        low = re.split(r"[><]", low, maxsplit=1)[0].strip(_LEADING_WRAP_CHARS)
        if low and _VALID_CMD_TOKEN_RE.match(low):
            out.append(low)
        break

    return out


def normalize_command_sequence(commands: Iterable[str] | Any) -> str:
    """Convert a session's command list into a space-joined sequence of base command names.

    Example:
        ["cd /tmp && wget <URL>", "chmod +x a.sh && ./a.sh"]
        -> "cd wget chmod exec_local"
    """
    if commands is None:
        return ""

    tokens: list[str] = []
    for raw_cmd in commands:
        if not raw_cmd:
            continue
        text = str(raw_cmd).strip()
        if not text:
            continue
        for clause in _split_shell_clauses(text):
            tokens.extend(_extract_subcommand_tokens(clause))

    return " ".join(tokens)


class CommandTfidfExtractor:
    """Wrapper around TfidfVectorizer that handles empty-command sessions safely."""

    def __init__(
        self,
        max_features: int = 200,
        ngram_range: tuple[int, int] = (1, 2),
        min_df: int = 1,
    ) -> None:
        self.max_features = max_features
        self.ngram_range = ngram_range
        self.min_df = min_df
        self._vectorizer: TfidfVectorizer | None = None
        self._empty_vocab: bool = False

    def fit(self, command_lists: Iterable[Any]) -> CommandTfidfExtractor:
        corpus = [normalize_command_sequence(cmds) for cmds in command_lists]
        if not any(corpus):
            self._empty_vocab = True
            self._vectorizer = None
            return self

        vec = TfidfVectorizer(
            token_pattern=r"[^\s]+",
            lowercase=True,
            ngram_range=self.ngram_range,
            max_features=self.max_features,
            min_df=self.min_df,
            sublinear_tf=True,
            dtype=np.float64,
        )
        try:
            vec.fit(corpus)
            self._vectorizer = vec
            self._empty_vocab = False
        except ValueError:
            # Fallback if min_df filters out all tokens on tiny toy splits
            self._vectorizer = None
            self._empty_vocab = True
        return self

    def transform(self, command_lists: Iterable[Any]) -> sparse.csr_matrix:
        corpus = [normalize_command_sequence(cmds) for cmds in command_lists]
        if self._empty_vocab or self._vectorizer is None:
            return sparse.csr_matrix((len(corpus), 0), dtype=np.float64)
        return self._vectorizer.transform(corpus).tocsr()

    def transform_single(self, commands: Any) -> sparse.csr_matrix:
        doc = normalize_command_sequence(commands)
        if self._empty_vocab or self._vectorizer is None:
            return sparse.csr_matrix((1, 0), dtype=np.float64)
        return self._vectorizer.transform([doc]).tocsr()

    def get_feature_names(self) -> list[str]:
        if self._empty_vocab or self._vectorizer is None:
            return []
        raw_names = self._vectorizer.get_feature_names_out()
        return [f"tfidf__{name.replace(' ', '_')}" for name in raw_names]
