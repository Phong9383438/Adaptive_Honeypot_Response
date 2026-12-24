"""Decision sidecar for the adaptive Cowrie (runs on the HOST, bound to the host-only IP).

Cowrie (in the VM) cannot host scikit-learn/xgboost (Python 3.12 vs the pinned project env, and the
VM has no Internet once isolated), so the thin hook in the VM asks this process over TCP:

    request  (one JSON object per line): {"id": 7, "session": "ab12", "events": [<cowrie events>]}
    response (one JSON object per line): {"id": 7, "ok": true, "decision": {...DecisionEngine output...}}

Safety: it only binds to an IPv4 literal inside ``lab.network_cidr`` (default 192.168.56.1) and refuses
anything else. Run:

    .venv\\Scripts\\python.exe -m sandbox.cowrie_adaptive.decision_sidecar --policy rule
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any

from src.common.config import default_config
from src.m5_sandbox_eval.cowrie_bridge.decision_engine import DecisionEngine
from src.m5_sandbox_eval.lab_traffic_gen.safety import ensure_in_lab

DEFAULT_PORT = 7070
MIN_TERMINATE_COMMANDS = 3  # early_terminate is only allowed once the session has shown this many commands
SLIM_KEYS = ("action", "action_scope", "predicted_label", "confidence", "parse_ms",
             "classifier_ms", "policy_ms", "total_e2e_ms", "policy_name", "model_mode")


def handle_request(engine: DecisionEngine, raw: bytes, force_action: str | None = None,
                   min_terminate_commands: int = MIN_TERMINATE_COMMANDS) -> dict[str, Any]:
    """Pure function (testable): one request line -> one response dict. Never raises.

    ``force_action`` is for hook smoke tests only (overrides the policy's action).
    ``min_terminate_commands``: with fewer commands seen (including the current one) an
    ``early_terminate`` decision is downgraded to ``static_default``: after 1-2 commands recon, bot and
    malware sessions look alike, and cutting them would lose the sessions worth watching.
    """
    req_id = None
    try:
        req = json.loads(raw)
        req_id = req.get("id")
        decision = engine.decide_from_events(str(req["session"]), list(req["events"]))
        slim = {k: decision[k] for k in SLIM_KEYS if k in decision}
        n_cmds = sum(1 for e in req["events"] if e.get("eventid") == "cowrie.command.input")
        if slim.get("action") == "early_terminate" and n_cmds < min_terminate_commands:
            slim["action"], slim["guard"] = "static_default", f"min_commands<{min_terminate_commands}"
        if force_action:
            slim["action"] = force_action
        return {"id": req_id, "ok": True, "decision": slim}
    except Exception as exc:  # fail-open on the Cowrie side: tell it we failed
        return {"id": req_id, "ok": False, "error": f"{type(exc).__name__}: {exc}"}


async def _serve_client(engine: DecisionEngine, force_action: str | None, min_cmds: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while line := await reader.readline():
            resp = handle_request(engine, line, force_action, min_cmds)
            writer.write((json.dumps(resp, separators=(",", ":")) + "\n").encode())
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def serve(engine: DecisionEngine, host: str, port: int, force_action: str | None = None,
                min_cmds: int = MIN_TERMINATE_COMMANDS) -> None:
    server = await asyncio.start_server(
        lambda r, w: _serve_client(engine, force_action, min_cmds, r, w), host, port, limit=1 << 22
    )
    print(f"decision sidecar ({engine.policy.name if hasattr(engine.policy, 'name') else 'policy'}) "
          f"listening on {host}:{port}", flush=True)
    async with server:
        await server.serve_forever()


def warm_up(engine: DecisionEngine) -> None:
    ev = [
        {"eventid": "cowrie.session.connect", "session": "warm", "src_ip": "192.168.56.1",
         "timestamp": "2026-01-01T00:00:00.000000Z"},
        {"eventid": "cowrie.login.success", "session": "warm", "username": "root", "password": "x",
         "timestamp": "2026-01-01T00:00:01.000000Z"},
        {"eventid": "cowrie.command.input", "session": "warm", "input": "uname -a",
         "timestamp": "2026-01-01T00:00:02.000000Z"},
    ]
    for _ in range(5):
        engine.decide_from_events("warm", ev)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description="Adaptive Cowrie decision sidecar (host-only).")
    p.add_argument("--policy", default="rule", choices=["static", "rule", "bandit"])
    p.add_argument("--host", default=None, help="Bind IP (default: 192.168.56.1, must be in lab.network_cidr).")
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--model", default=None)
    p.add_argument("--min-terminate-commands", type=int, default=MIN_TERMINATE_COMMANDS,
                   help="early_terminate only after this many commands in the session (default 3).")
    p.add_argument("--force-action", default=None,
                   choices=["static_default", "tarpit_delay", "mock_rich_output", "early_terminate"],
                   help="SMOKE TESTS ONLY: override every decision. Never use for a measured run.")
    args = p.parse_args(argv)
    cfg = default_config()
    host = ensure_in_lab(args.host or "192.168.56.1", cfg)
    engine = DecisionEngine(policy_name=args.policy, model_path=args.model, cfg=cfg)
    warm_up(engine)
    if args.force_action:
        print(f"WARNING: --force-action {args.force_action}: smoke test only", flush=True)
    print(f"model mode: {engine.bundle.metadata.get('mode', 'UNKNOWN')}", flush=True)
    try:
        asyncio.run(serve(engine, host, args.port, args.force_action, args.min_terminate_commands))
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
