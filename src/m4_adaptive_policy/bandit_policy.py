"""Contextual bandit response policy (M4).

Tabular epsilon-greedy over a small discretised context:
    (predicted class, confident?, file downloaded?, step bucket)
Each arm is one ``Action``. Because an action's value shows up in how long the
attacker stays, each decision is credited with the *return-to-go* of the episode
(sum of remaining info - cost rewards), estimated by incremental sample averages.

All hyper-parameters and the seed come from ``configs/project_config.yaml``.
Learning happens only against the simulator / sandbox sessions (never real hosts).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np

from src.common.config import default_config, get_seed
from src.m4_adaptive_policy.attacker_simulator import AttackerSimulator
from src.m4_adaptive_policy.state_action_space import (
    Action,
    State,
    ensure_sandbox_only,
    parse_action,
)

ACTIONS: tuple[Action, ...] = tuple(Action)

Context = tuple[int, int, int, int]


class BanditPolicy:
    name = "bandit"

    def __init__(self, cfg: dict[str, Any] | None = None, seed: int | None = None) -> None:
        self.cfg = cfg or default_config()
        ensure_sandbox_only(self.cfg)
        b = self.cfg["bandit"]
        self.seed = get_seed(self.cfg) if seed is None else int(seed)
        self.rng = np.random.default_rng(self.seed)
        self.eps_start = float(b["epsilon_start"])
        self.eps_end = float(b["epsilon_end"])
        self.decay_episodes = max(1, int(b["decay_episodes"]))
        self.step_edges = [int(x) for x in b["step_bucket_edges"]]
        self.init_value = float(b["init_value"])
        self.conf_threshold = float(self.cfg["policy"]["confidence_threshold"])
        self.default_action = parse_action(self.cfg["policy"]["default_action"])
        self.explore = False  # greedy by default; train() switches it on
        self.epsilon = self.eps_end
        self.q: dict[Context, np.ndarray] = {}
        self.n: dict[Context, np.ndarray] = {}

    # ---- context & selection --------------------------------------------
    def context(self, state: State) -> Context:
        step_bucket = int(np.searchsorted(self.step_edges, state.n_commands, side="right"))
        return (
            state.predicted_class,
            int(state.confidence >= self.conf_threshold),
            int(state.file_downloaded),
            step_bucket,
        )

    def _arrays(self, ctx: Context) -> tuple[np.ndarray, np.ndarray]:
        if ctx not in self.q:
            self.q[ctx] = np.full(len(ACTIONS), self.init_value)
            self.n[ctx] = np.zeros(len(ACTIONS), dtype=int)
        return self.q[ctx], self.n[ctx]

    def select_action(self, state: State) -> Action:
        ctx = self.context(state)
        q, n = self._arrays(ctx)
        if self.explore and self.rng.random() < self.epsilon:
            return ACTIONS[int(self.rng.integers(len(ACTIONS)))]
        if n.sum() == 0:                       # never-seen context -> safe default
            return self.default_action
        tried = np.flatnonzero(n > 0)          # only trust arms that have data
        best = tried[q[tried] == q[tried].max()]
        return ACTIONS[int(self.rng.choice(best))]

    def update(self, state: State, action: Action, reward: float) -> None:
        ctx = self.context(state)
        q, n = self._arrays(ctx)
        i = ACTIONS.index(parse_action(action))
        n[i] += 1
        q[i] += (reward - q[i]) / n[i]

    # ---- training ----------------------------------------------------------
    def train(self, sim: AttackerSimulator | None = None, n_episodes: int | None = None) -> dict[str, float]:
        """Train on simulator episodes; returns mean training reward (last 10%)."""
        sim = sim or AttackerSimulator(self.cfg, self.seed)
        n_episodes = int(n_episodes or self.cfg["bandit"]["train_episodes"])
        self.explore = True
        rewards: list[float] = []
        for ep in range(n_episodes):
            self.epsilon = max(
                self.eps_end,
                self.eps_start - (self.eps_start - self.eps_end) * ep / self.decay_episodes,
            )
            state = sim.reset()
            traj: list[tuple[State, Action, float]] = []
            done = False
            while not done:
                action = self.select_action(state)
                res = sim.step(action)
                traj.append((state, action, res.reward))
                state, done = res.state, res.done
            togo = 0.0
            for s, a, r in reversed(traj):
                togo += r
                self.update(s, a, togo)
            rewards.append(sum(r for _, _, r in traj))
        self.explore = False
        tail = rewards[-max(1, n_episodes // 10):]
        return {"episodes": n_episodes, "mean_reward_last10pct": float(np.mean(tail))}

    # ---- persistence ----------------------------------------------------------
    def save(self, path: str | Path) -> None:
        payload = {
            "seed": self.seed,
            "actions": [a.value for a in ACTIONS],
            "q": {",".join(map(str, k)): v.tolist() for k, v in self.q.items()},
            "n": {",".join(map(str, k)): v.tolist() for k, v in self.n.items()},
        }
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(payload, indent=1), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path, cfg: dict[str, Any] | None = None) -> "BanditPolicy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        pol = cls(cfg, seed=data["seed"])
        if data["actions"] != [a.value for a in ACTIONS]:
            raise ValueError("Saved bandit actions do not match current config.")
        for key, vals in data["q"].items():
            ctx = tuple(int(x) for x in key.split(","))
            pol.q[ctx] = np.array(vals, dtype=float)
            pol.n[ctx] = np.array(data["n"][key], dtype=int)
        return pol
