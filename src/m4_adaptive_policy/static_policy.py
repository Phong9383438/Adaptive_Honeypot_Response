"""Static baseline: always keep the stock Cowrie response (no adaptation)."""

from __future__ import annotations

from typing import Any

from src.common.config import default_config
from src.m4_adaptive_policy.state_action_space import (
    Action,
    State,
    ensure_sandbox_only,
    parse_action,
)


class StaticPolicy:
    """Always returns ``policy.default_action`` (``static_default``)."""

    name = "static"

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        self.cfg = cfg or default_config()
        ensure_sandbox_only(self.cfg)
        self.default_action = parse_action(self.cfg["policy"]["default_action"])

    def select_action(self, state: State) -> Action:
        return self.default_action
