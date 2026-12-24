import json

import pytest

from sandbox.cowrie_adaptive import decision_sidecar as sc
from src.m5_sandbox_eval.cowrie_bridge.decision_engine import DecisionEngine


@pytest.fixture(scope="module")
def engine():
    return DecisionEngine(policy_name="rule")


def _events(n_cmds=1):
    ev = [
        {"eventid": "cowrie.session.connect", "session": "s1", "src_ip": "192.168.56.1", "timestamp": "2026-01-01T00:00:00.000000Z"},
        {"eventid": "cowrie.login.success", "session": "s1", "username": "root", "password": "x", "timestamp": "2026-01-01T00:00:01.000000Z"},
    ]
    for i in range(n_cmds):
        ev.append({"eventid": "cowrie.command.input", "session": "s1", "input": "uname -a", "timestamp": f"2026-01-01T00:00:0{2 + i}.000000Z"})
    return ev


def test_request_returns_slim_decision(engine):
    resp = sc.handle_request(engine, json.dumps({"id": 5, "session": "s1", "events": _events()}).encode())
    assert resp["id"] == 5 and resp["ok"] is True
    assert resp["decision"]["action"] in {"static_default", "tarpit_delay", "mock_rich_output", "early_terminate"}
    assert "total_e2e_ms" in resp["decision"] and "probabilities" not in resp["decision"]


def test_bad_request_never_raises(engine):
    resp = sc.handle_request(engine, b"not json")
    assert resp["ok"] is False and resp["id"] is None
    resp = sc.handle_request(engine, json.dumps({"id": 9, "events": []}).encode())
    assert resp["ok"] is False and resp["id"] == 9


def test_refuses_non_lab_bind():
    with pytest.raises(Exception):
        sc.main(["--host", "0.0.0.0"])
    with pytest.raises(Exception):
        sc.main(["--host", "192.168.1.22"])


def _req(n_cmds, cmd="uname -a"):
    ev = _events(n_cmds)
    for e in ev:
        if e["eventid"] == "cowrie.command.input":
            e["input"] = cmd
    return json.dumps({"id": 1, "session": "s1", "events": ev}).encode()


def test_early_terminate_guard_needs_min_commands(engine):
    """A recon-looking prefix of 1-2 commands must not be cut; from the 3rd command it may be."""
    raw1 = _req(1)
    assert sc.handle_request(engine, raw1, min_terminate_commands=0)["decision"]["action"] == "early_terminate"
    guarded = sc.handle_request(engine, raw1)["decision"]
    assert guarded["action"] == "static_default" and guarded["guard"].startswith("min_commands")
    assert sc.handle_request(engine, _req(2))["decision"]["action"] == "static_default"
    assert sc.handle_request(engine, _req(3), min_terminate_commands=3)["decision"].get("guard") is None
