import json

from sandbox.demo.decision_watch import format_decision, render
from sandbox.demo.demo_attacker import ACTS, ORDER
from src.common.config import default_config
from src.m5_sandbox_eval.lab_traffic_gen.safety import ensure_in_lab


def test_acts_cover_expected_order_and_urls_stay_in_lab():
    assert ORDER == ("bot", "human", "malware")
    cfg = default_config()
    for act in ACTS.values():
        for cmd in act.commands:
            if "http://" in cmd or "https://" in cmd:
                host = cmd.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0]
                ensure_in_lab(host, cfg)  # raises if outside lab.network_cidr


def test_format_decision_shows_action_guard_and_skips_other_events():
    ev = {"eventid": "t15.decision", "command": "enable", "predicted_label": "recon_scan", "confidence": 0.61,
          "action": "static_default", "applied": "static_default", "guard": "min_commands", "rtt_ms": 3.4}
    line = format_decision(ev, color=False)
    assert "recon_scan" in line and "static_default" in line and "guard=min_commands" in line
    assert format_decision({"eventid": "cowrie.command.input"}) is None
    assert format_decision({"eventid": "t15.decision", "action": "tarpit_delay", "predicted_label": None}, color=False)


def test_render_ignores_bad_json():
    lines = ["not json", json.dumps({"eventid": "t15.decision", "action": "tarpit_delay", "command": "ls",
                                      "predicted_label": "automated_bot", "confidence": 0.9, "applied": "tarpit_delay"})]
    out = list(render(lines, color=False))
    assert len(out) == 1 and "tarpit_delay" in out[0]


def test_render_marks_each_new_session():
    def ev(sid):
        return json.dumps({"eventid": "t15.decision", "session": sid, "action": "static_default", "command": "ls",
                           "predicted_label": "recon_scan", "confidence": 0.9})
    out = list(render([ev("a"), ev("a"), ev("b")], color=False))
    assert sum("Phien #" in o for o in out) == 2 and "Phien #2" in out[-2]
