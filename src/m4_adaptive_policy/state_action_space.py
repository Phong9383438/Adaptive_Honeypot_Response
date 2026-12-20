"""State and action space for the adaptive response policy (M4).

Actions are read from ``configs/project_config.yaml`` (``policy.actions``) so
nothing is hardcoded. Every action is scoped to the *current session inside the
isolated host-only lab*; ``ensure_sandbox_only`` enforces this at runtime.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from src.common.config import default_config
from src.common.taxonomy import ALL_CLASS_IDS, label_to_id

_cfg = default_config()

# Action.STATIC_DEFAULT == "static_default", etc. Members come from the YAML.
Action = Enum("Action", {name.upper(): name for name in _cfg["policy"]["actions"]}, type=str)
Action.__doc__ = "Response actions available to the honeypot (from policy.actions)."
Action.__module__ = __name__

ACTION_SCOPE: str = _cfg["policy"]["action_scope"]
REQUIRED_NETWORK_MODE = "host-only"


def parse_action(value: str | Action) -> Action:
    """Convert an action name from config into an Action member."""
    if isinstance(value, Action):
        return value
    try:
        return Action(str(value).strip().lower())
    except ValueError as exc:
        valid = [a.value for a in Action]
        raise ValueError(f"Unknown action '{value}'. Expected one of {valid}.") from exc


def action_scope(action: Action) -> str:
    """Scope an action may affect. Always the single sandbox session."""
    parse_action(action)
    return ACTION_SCOPE


def ensure_sandbox_only(cfg: dict[str, Any] | None = None) -> None:
    """Raise unless config confines all actions to the isolated host-only lab."""
    cfg = cfg or default_config()
    safety = cfg.get("safety", {})
    if safety.get("sandbox_only") is not True:
        raise RuntimeError("Safety violation: safety.sandbox_only must be true.")
    if safety.get("allowed_network_mode") != REQUIRED_NETWORK_MODE:
        raise RuntimeError(
            f"Safety violation: allowed_network_mode must be '{REQUIRED_NETWORK_MODE}'."
        )
    if cfg["policy"].get("action_scope") != "sandbox_session":
        raise RuntimeError("Safety violation: policy.action_scope must be 'sandbox_session'.")


@dataclass(frozen=True)
class State:
    """Observable session state at decision time. Contains no IP information."""

    predicted_class: int          # taxonomy class ID (0..5)
    confidence: float             # classifier confidence in [0, 1]
    n_commands: int               # commands executed so far in the session
    file_downloaded: bool = False  # session already fetched/dropped a file

    def __post_init__(self) -> None:
        # label_to_id accepts names too; normalise to an int ID.
        object.__setattr__(self, "predicted_class", label_to_id(self.predicted_class))
        if self.predicted_class not in ALL_CLASS_IDS:
            raise ValueError(f"Invalid predicted_class: {self.predicted_class}")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError(f"confidence must be in [0, 1], got {self.confidence}")
        if self.n_commands < 0:
            raise ValueError("n_commands must be >= 0")
