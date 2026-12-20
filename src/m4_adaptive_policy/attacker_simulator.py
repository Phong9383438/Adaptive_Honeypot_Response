"""Attacker simulator for offline policy comparison (M4).

A sequential environment: one episode = one attacker session. At each step the
attacker issues a command, the policy picks a response ``Action`` from the
observed ``State``, and the attacker keeps going with a probability that depends
on (true class, action). Reward = information gained - action cost.

IMPORTANT LIMITATION: every probability/gain/cost comes from the ``simulator``
section of ``configs/project_config.yaml`` and is a team assumption, not a
measurement. Results from this module compare policies *under those assumptions*
and must be reported separately from real Cowrie sandbox numbers (M5).
Nothing here touches the network; it is pure in-process simulation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

import numpy as np

from src.common.config import default_config, get_seed
from src.common.taxonomy import ALL_CLASS_IDS, ID_TO_LABEL, label_to_id
from src.m4_adaptive_policy.state_action_space import (
    Action,
    State,
    ensure_sandbox_only,
    parse_action,
)


class Policy(Protocol):
    name: str

    def select_action(self, state: State) -> Action: ...


@dataclass(frozen=True)
class StepResult:
    state: State
    reward: float
    done: bool
    info_gain: float
    cost: float


@dataclass(frozen=True)
class EpisodeStats:
    true_class: int
    total_reward: float
    total_info: float
    total_cost: float
    n_commands: int
    file_downloaded: bool


class AttackerSimulator:
    """Seeded, config-driven attacker environment."""

    def __init__(self, cfg: dict[str, Any] | None = None, seed: int | None = None) -> None:
        self.cfg = cfg or default_config()
        ensure_sandbox_only(self.cfg)
        sim = self.cfg["simulator"]
        self.seed = get_seed(self.cfg) if seed is None else int(seed)
        self.rng = np.random.default_rng(self.seed)

        self.max_steps = int(sim["max_steps"])
        self.info_weight = float(sim["info_weight"])
        self.cost_weight = float(sim["cost_weight"])
        self.accuracy = float(sim["classifier_accuracy"])
        self.conf_ok = tuple(sim["confidence_correct"])
        self.conf_bad = tuple(sim["confidence_wrong"])

        self.prior = self._by_class(sim["class_prior"])
        self.download_p = self._by_class(sim["download_prob_per_step"])
        self.info_gain = self._by_class(sim["info_gain_per_command"])
        self.action_cost = {parse_action(a): float(v) for a, v in sim["action_cost"].items()}
        self.continue_p = {
            label_to_id(c): {parse_action(a): float(p) for a, p in row.items()}
            for c, row in sim["continue_prob"].items()
        }
        self._validate()

        self._class_ids = np.array(ALL_CLASS_IDS)
        probs = np.array([self.prior[c] for c in ALL_CLASS_IDS], dtype=float)
        self._prior_vec = probs / probs.sum()

        self._true_class = 0
        self._pred_class = 0
        self._confidence = 1.0
        self._n = 0
        self._downloaded = False
        self._done = True
        self._episode = [0.0, 0.0, 0.0]  # reward, info, cost

    # ---- setup helpers -------------------------------------------------
    @staticmethod
    def _by_class(mapping: dict[str, float]) -> dict[int, float]:
        return {label_to_id(k): float(v) for k, v in mapping.items()}

    def _validate(self) -> None:
        for name, table in (
            ("class_prior", self.prior),
            ("download_prob_per_step", self.download_p),
            ("info_gain_per_command", self.info_gain),
            ("continue_prob", self.continue_p),
        ):
            if set(table) != set(ALL_CLASS_IDS):
                raise ValueError(f"simulator.{name} must cover all 6 classes.")
        if set(self.action_cost) != set(Action):
            raise ValueError("simulator.action_cost must cover every action.")
        for cid, row in self.continue_p.items():
            if set(row) != set(Action):
                raise ValueError(f"continue_prob[{ID_TO_LABEL[cid]}] must cover every action.")
            if not all(0.0 <= p <= 1.0 for p in row.values()):
                raise ValueError("continue_prob values must be in [0, 1].")
        if not 0.0 <= self.accuracy <= 1.0:
            raise ValueError("classifier_accuracy must be in [0, 1].")

    # ---- environment API ----------------------------------------------
    def reset(self, true_class: int | str | None = None) -> State:
        """Start a new episode. Optionally force the attacker's true class."""
        if true_class is None:
            self._true_class = int(self.rng.choice(self._class_ids, p=self._prior_vec))
        else:
            self._true_class = label_to_id(true_class)

        if self.rng.random() < self.accuracy:
            self._pred_class = self._true_class
            lo, hi = self.conf_ok
        else:
            others = [c for c in ALL_CLASS_IDS if c != self._true_class]
            self._pred_class = int(self.rng.choice(others))
            lo, hi = self.conf_bad
        self._confidence = float(self.rng.uniform(lo, hi))
        self._n = 0
        self._downloaded = False
        self._done = False
        self._episode = [0.0, 0.0, 0.0]
        return self._state()

    def step(self, action: Action | str) -> StepResult:
        """Attacker issues one command; ``action`` is the honeypot's response."""
        if self._done:
            raise RuntimeError("Episode finished; call reset().")
        action = parse_action(action)
        cid = self._true_class

        self._n += 1
        if not self._downloaded and self.rng.random() < self.download_p[cid]:
            self._downloaded = True

        info = self.info_weight * self.info_gain[cid]
        cost = self.cost_weight * self.action_cost[action]
        reward = info - cost

        keep_going = self.rng.random() < self.continue_p[cid][action]
        self._done = (not keep_going) or self._n >= self.max_steps

        self._episode[0] += reward
        self._episode[1] += info
        self._episode[2] += cost
        return StepResult(self._state(), reward, self._done, info, cost)

    def _state(self) -> State:
        return State(self._pred_class, self._confidence, self._n, self._downloaded)

    # ---- episode helpers ------------------------------------------------
    def run_episode(self, policy: Policy, true_class: int | str | None = None) -> EpisodeStats:
        state = self.reset(true_class)
        done = False
        while not done:
            result = self.step(policy.select_action(state))
            state, done = result.state, result.done
        return EpisodeStats(
            true_class=self._true_class,
            total_reward=self._episode[0],
            total_info=self._episode[1],
            total_cost=self._episode[2],
            n_commands=self._n,
            file_downloaded=self._downloaded,
        )


def evaluate_policy(
    policy: Policy,
    n_episodes: int = 2000,
    cfg: dict[str, Any] | None = None,
    seed: int | None = None,
) -> dict[str, Any]:
    """Run ``n_episodes`` and summarise reward/info/length, overall and per true class.

    Same ``seed`` => same attacker/classifier draws sequence, so policies can be
    compared fairly on identical conditions.
    """
    sim = AttackerSimulator(cfg, seed)
    episodes = [sim.run_episode(policy) for _ in range(n_episodes)]

    def summarise(eps: list[EpisodeStats]) -> dict[str, float]:
        return {
            "n": len(eps),
            "mean_reward": float(np.mean([e.total_reward for e in eps])),
            "mean_info": float(np.mean([e.total_info for e in eps])),
            "mean_cost": float(np.mean([e.total_cost for e in eps])),
            "mean_commands": float(np.mean([e.n_commands for e in eps])),
        }

    per_class = {
        ID_TO_LABEL[c]: summarise([e for e in episodes if e.true_class == c])
        for c in ALL_CLASS_IDS
        if any(e.true_class == c for e in episodes)
    }
    return {"policy": getattr(policy, "name", type(policy).__name__), "overall": summarise(episodes), "per_class": per_class}
