"""Unit tests for M4 bandit policy and ablation helpers."""

import copy

import numpy as np
import pytest

from src.common.config import default_config
from src.common.taxonomy import BehaviorClass
from src.m4_adaptive_policy.attacker_simulator import AttackerSimulator, evaluate_policy
from src.m4_adaptive_policy.bandit_policy import ACTIONS, BanditPolicy
from src.m4_adaptive_policy.run_policy_ablation import measure_latency
from src.m4_adaptive_policy.state_action_space import Action, State
from src.m4_adaptive_policy.static_policy import StaticPolicy


def _s(cls=BehaviorClass.HUMAN_INTERACTIVE, conf=0.9, n=0, dl=False):
    return State(int(cls), conf, n, dl)


def test_actions_come_from_config():
    assert [a.value for a in ACTIONS] == default_config()["policy"]["actions"]


def test_context_buckets_follow_config():
    p = BanditPolicy()
    edges = default_config()["bandit"]["step_bucket_edges"]
    assert p.context(_s(n=0))[3] == 0
    assert p.context(_s(n=edges[0]))[3] == 1
    assert p.context(_s(n=edges[-1] + 50))[3] == len(edges)
    assert p.context(_s(conf=0.1))[1] == 0 and p.context(_s(conf=0.99))[1] == 1


def test_unseen_context_uses_safe_default_even_when_exploring_off():
    assert BanditPolicy().select_action(_s()) is Action.STATIC_DEFAULT


def test_incremental_mean_update_and_greedy_choice():
    p = BanditPolicy()
    s = _s()
    p.update(s, Action.TARPIT_DELAY, 1.0)
    p.update(s, Action.TARPIT_DELAY, 3.0)
    p.update(s, Action.MOCK_RICH_OUTPUT, 5.0)
    q, n = p.q[p.context(s)], p.n[p.context(s)]
    assert q[ACTIONS.index(Action.TARPIT_DELAY)] == pytest.approx(2.0)
    assert n[ACTIONS.index(Action.TARPIT_DELAY)] == 2
    assert p.select_action(s) is Action.MOCK_RICH_OUTPUT


def test_training_is_reproducible_with_seed():
    a, b = BanditPolicy(seed=3), BanditPolicy(seed=3)
    a.train(n_episodes=300)
    b.train(n_episodes=300)
    assert a.q.keys() == b.q.keys()
    assert all(np.allclose(a.q[k], b.q[k]) for k in a.q)


def test_trained_bandit_beats_static_on_held_out_seed():
    cfg = default_config()
    seed = cfg["project"]["random_seed"]
    bandit = BanditPolicy(cfg, seed)
    bandit.train(n_episodes=3000)
    bandit_r = evaluate_policy(bandit, 1500, cfg, seed + 1)["overall"]["mean_reward"]
    static_r = evaluate_policy(StaticPolicy(cfg), 1500, cfg, seed + 1)["overall"]["mean_reward"]
    assert bandit_r > static_r


def test_save_load_roundtrip(tmp_path):
    p = BanditPolicy(seed=1)
    p.train(n_episodes=200)
    p.save(tmp_path / "b.json")
    q = BanditPolicy.load(tmp_path / "b.json")
    s = _s()
    assert q.select_action(s) is p.select_action(s)
    assert all(np.allclose(p.q[k], q.q[k]) for k in p.q)


def test_unsafe_config_rejected():
    cfg = copy.deepcopy(default_config())
    cfg["safety"]["allowed_network_mode"] = "bridged"
    with pytest.raises(RuntimeError):
        BanditPolicy(cfg)


def test_latency_has_configured_percentiles():
    out = measure_latency(BanditPolicy(), n_calls=500)
    assert set(out) == {f"p{p}_ms" for p in default_config()["evaluation"]["latency_percentiles"]}
    assert 0 < out["p50_ms"] <= out["p99_ms"]
