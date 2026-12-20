"""Unit tests for M4 attacker simulator and static baseline."""

import copy

import pytest

from src.common.config import default_config, get_seed
from src.common.taxonomy import BehaviorClass
from src.m4_adaptive_policy.attacker_simulator import AttackerSimulator, evaluate_policy
from src.m4_adaptive_policy.rule_policy import RulePolicy
from src.m4_adaptive_policy.state_action_space import Action, State
from src.m4_adaptive_policy.static_policy import StaticPolicy


def test_default_seed_comes_from_config():
    assert AttackerSimulator().seed == get_seed() == 42


def test_same_seed_is_reproducible():
    a = evaluate_policy(RulePolicy(), 300, seed=7)
    b = evaluate_policy(RulePolicy(), 300, seed=7)
    assert a == b


def test_static_policy_always_default():
    s = State(int(BehaviorClass.RECON_SCAN), 0.99, 0)
    assert StaticPolicy().select_action(s) is Action.STATIC_DEFAULT


def test_early_terminate_ends_episode_with_no_info_loss_cost():
    sim = AttackerSimulator(seed=1)
    sim.reset(BehaviorClass.HUMAN_INTERACTIVE)
    res = sim.step(Action.EARLY_TERMINATE)
    assert res.done and res.cost == 0.0
    with pytest.raises(RuntimeError):
        sim.step(Action.STATIC_DEFAULT)


def test_max_steps_cap():
    cfg = copy.deepcopy(default_config())
    for row in cfg["simulator"]["continue_prob"].values():
        row["static_default"] = 1.0
    cfg["simulator"]["max_steps"] = 5
    stats = AttackerSimulator(cfg, 0).run_episode(StaticPolicy(cfg), BehaviorClass.LLM_AGENT)
    assert stats.n_commands == 5


def test_reward_is_info_minus_cost():
    sim = AttackerSimulator(seed=3)
    sim.reset(BehaviorClass.HUMAN_INTERACTIVE)
    res = sim.step(Action.MOCK_RICH_OUTPUT)
    assert res.reward == pytest.approx(res.info_gain - res.cost)
    assert res.info_gain == pytest.approx(1.5) and res.cost == pytest.approx(0.10)


def test_state_has_no_ip_and_is_valid():
    sim = AttackerSimulator(seed=5)
    state = sim.reset()
    assert isinstance(state, State)
    assert not hasattr(state, "src_ip_hash")
    assert 0.0 <= state.confidence <= 1.0 and state.n_commands == 0


def test_evaluate_policy_reports_all_classes():
    out = evaluate_policy(StaticPolicy(), 1500)
    assert out["policy"] == "static"
    assert set(out["per_class"]) == {
        "recon_scan", "brute_force", "malware_delivery",
        "automated_bot", "human_interactive", "llm_agent",
    }


def test_rule_beats_static_on_human_sessions():
    # Under the config assumptions, mock output keeps humans engaged longer.
    sim_cfg = default_config()
    static = AttackerSimulator(sim_cfg, 11)
    rule = AttackerSimulator(sim_cfg, 11)
    # Force a confident-correct classifier so only the policy differs.
    for s in (static, rule):
        s.accuracy = 1.0
    st = [static.run_episode(StaticPolicy(), BehaviorClass.HUMAN_INTERACTIVE).total_reward for _ in range(800)]
    ru = [rule.run_episode(RulePolicy(), BehaviorClass.HUMAN_INTERACTIVE).total_reward for _ in range(800)]
    assert sum(ru) / len(ru) > sum(st) / len(st)


def test_incomplete_config_is_rejected():
    cfg = copy.deepcopy(default_config())
    del cfg["simulator"]["continue_prob"]["llm_agent"]
    with pytest.raises(ValueError):
        AttackerSimulator(cfg)


def test_unsafe_config_is_rejected():
    cfg = copy.deepcopy(default_config())
    cfg["safety"]["sandbox_only"] = False
    with pytest.raises(RuntimeError):
        AttackerSimulator(cfg)
