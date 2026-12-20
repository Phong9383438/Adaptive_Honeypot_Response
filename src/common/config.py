"""Central YAML config loader (single source of truth: configs/project_config.yaml)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "configs" / "project_config.yaml"


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load the project YAML config (defaults to configs/project_config.yaml)."""
    cfg_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    with cfg_path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not isinstance(cfg, dict):
        raise ValueError(f"Config {cfg_path} must contain a YAML mapping.")
    return cfg


@lru_cache(maxsize=1)
def default_config() -> dict[str, Any]:
    """Cached default config. Treat the result as read-only."""
    return load_config()


def get_seed(cfg: dict[str, Any] | None = None) -> int:
    """Global random seed from project.random_seed."""
    return int((cfg or default_config())["project"]["random_seed"])
