"""Rule-based response policy: strong expert baseline for the bandit (M4)."""

from __future__ import annotations

from typing import Any

from src.common.config import default_config
from src.common.taxonomy import ALL_CLASS_IDS, label_to_id
from src.m4_adaptive_policy.state_action_space import (
    Action,
    State,
    action_scope,
    ensure_sandbox_only,
    parse_action,
)


class RulePolicy:
    """Maps predicted behavior class -> response action using ``policy.rule_table``.

    Rules, in order:
      1. Confidence below ``policy.confidence_threshold`` -> default action.
      2. A file was already downloaded -> default action (keep stock behavior
         so the payload/IoC is captured intact).
      3. Otherwise look up the class in the rule table.
    """

    name = "rule"

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        self.cfg = cfg or default_config()
        ensure_sandbox_only(self.cfg)
        pol = self.cfg["policy"]
        self.default_action = parse_action(pol["default_action"])
        self.threshold = float(pol["confidence_threshold"])
        self.table: dict[int, Action] = {
            label_to_id(label): parse_action(act) for label, act in pol["rule_table"].items()
        }
        missing = set(ALL_CLASS_IDS) - set(self.table)
        if missing:
            raise ValueError(f"rule_table missing classes: {sorted(missing)}")

    def select_action(self, state: State) -> Action:
        if state.confidence < self.threshold:
            return self.default_action
        if state.file_downloaded:
            return self.default_action
        return self.table[state.predicted_class]

    def scope_of(self, action: Action) -> str:
        return action_scope(action)
