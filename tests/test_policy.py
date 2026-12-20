"""Unit tests for M4: state/action space and rule policy."""

import copy

import pytest
import yaml

from src.common.config import DEFAULT_CONFIG_PATH, default_config, get_seed, load_config
from src.common.taxonomy import ALL_CLASS_IDS, BehaviorClass
from src.m4_adaptive_policy.rule_policy import RulePolicy
from src.m4_adaptive_policy.state_action_space import (
    ACTION_SCOPE,
    Action,
    State,
    action_scope,
    ensure_sandbox_only,
    parse_action,
)


def _state(cls, conf=0.95, n=3, dl=False):
    return State(predicted_class=int(cls), confidence=conf, n_commands=n, file_downloaded=dl)


def test_config_and_seed_read_from_yaml():
    with open(DEFAULT_CONFIG_PATH, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    assert get_seed() == raw["project"]["random_seed"] == 42
    assert load_config()["policy"] == default_config()["policy"]


def test_action_enum_matches_yaml():
    assert [a.value for a in Action] == default_config()["policy"]["actions"]
    assert {a.value for a in Action} == {
        "static_default", "tarpit_delay", "mock_rich_output", "early_terminate",
    }
    assert parse_action("TARPIT_DELAY") is Action.TARPIT_DELAY
    with pytest.raises(ValueError):
        parse_action("rm_rf")


@pytest.mark.parametrize(
    "cls,expected",
    [
        (BehaviorClass.RECON_SCAN, Action.EARLY_TERMINATE),
        (BehaviorClass.BRUTE_FORCE, Action.TARPIT_DELAY),
        (BehaviorClass.MALWARE_DELIVERY, Action.STATIC_DEFAULT),
        (BehaviorClass.AUTOMATED_BOT, Action.TARPIT_DELAY),
        (BehaviorClass.HUMAN_INTERACTIVE, Action.MOCK_RICH_OUTPUT),
        (BehaviorClass.LLM_AGENT, Action.MOCK_RICH_OUTPUT),
    ],
)
def test_rule_mapping(cls, expected):
    assert RulePolicy().select_action(_state(cls)) is expected


def test_rule_table_covers_all_classes():
    policy = RulePolicy()
    assert set(policy.table) == set(ALL_CLASS_IDS)


def test_low_confidence_and_downloaded_file_fall_back_to_default():
    policy = RulePolicy()
    assert policy.select_action(_state(BehaviorClass.RECON_SCAN, conf=0.3)) is Action.STATIC_DEFAULT
    assert (
        policy.select_action(_state(BehaviorClass.HUMAN_INTERACTIVE, dl=True))
        is Action.STATIC_DEFAULT
    )


def test_state_validation():
    with pytest.raises(ValueError):
        State(predicted_class=9, confidence=0.5, n_commands=1)
    with pytest.raises(ValueError):
        State(predicted_class=1, confidence=1.5, n_commands=1)
    with pytest.raises(ValueError):
        State(predicted_class=1, confidence=0.5, n_commands=-1)
    assert State("llm_agent", 0.9, 2).predicted_class == int(BehaviorClass.LLM_AGENT)


def test_all_actions_scoped_to_sandbox_session():
    assert ACTION_SCOPE == "sandbox_session"
    policy = RulePolicy()
    for action in Action:
        assert action_scope(action) == "sandbox_session"
        assert policy.scope_of(action) == "sandbox_session"
    ensure_sandbox_only()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c["safety"].__setitem__("sandbox_only", False),
        lambda c: c["safety"].__setitem__("allowed_network_mode", "bridged"),
        lambda c: c["policy"].__setitem__("action_scope", "network"),
    ],
)
def test_unsafe_config_is_rejected(mutate):
    cfg = copy.deepcopy(default_config())
    mutate(cfg)
    with pytest.raises(RuntimeError):
        ensure_sandbox_only(cfg)
    with pytest.raises(RuntimeError):
        RulePolicy(cfg)
