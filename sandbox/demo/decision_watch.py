"""Pretty-prints Cowrie's ``t15.decision`` events live (what the sidecar decided for each command).

    python -m sandbox.demo.decision_watch            # follow the VM's cowrie.json over SSH
    python -m sandbox.demo.decision_watch --file x.json   # replay a saved log (for tests / dry runs)
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import Iterable

VM = "labadmin@192.168.56.10"
LOG = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"
COLORS = {"static_default": "\033[37m", "tarpit_delay": "\033[33m", "mock_rich_output": "\033[36m",
          "early_terminate": "\033[31m"}


def format_decision(ev: dict, color: bool = True) -> str | None:
    """One line per ``t15.decision`` event; None for any other event."""
    if ev.get("eventid") != "t15.decision":
        return None
    action = str(ev.get("action"))
    applied = ev.get("applied")
    cmd = str(ev.get("command", ""))[:40]
    conf = ev.get("confidence")
    label = ev.get("predicted_label") or "?"
    conf_txt = f"{float(conf):.2f}" if isinstance(conf, (int, float)) else "-"
    extra = []
    if ev.get("guard"):
        extra.append(f"guard={ev['guard']}")
    if ev.get("failopen"):
        extra.append(f"FAIL-OPEN({ev['failopen']})")
    if applied and applied != action:
        extra.append(f"applied={applied}")
    rtt = ev.get("rtt_ms")
    if isinstance(rtt, (int, float)):
        extra.append(f"rtt={rtt:.1f}ms")
    c, r = (COLORS.get(action, ""), RESET) if color else ("", "")
    return f"{cmd:<40} {label:<18} {conf_txt:>5}  {c}{action:<17}{r} {' '.join(extra)}"


def render(lines: Iterable[str], color: bool = True) -> Iterable[str]:
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        out = format_decision(ev, color)
        if out:
            yield out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--file", help="read a local cowrie.json instead of following the VM")
    p.add_argument("--no-color", action="store_true")
    args = p.parse_args(argv)
    color = not args.no_color
    if color and sys.platform == "win32":
        import os
        os.system("")  # turns on ANSI colour handling in the legacy Windows console (else raw [33m codes show)
    print(f"{BOLD}{'command':<40} {'predicted':<18} {'conf':>5}  {'action':<17} details{RESET}" if color
          else f"{'command':<40} {'predicted':<18} {'conf':>5}  {'action':<17} details")
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            for out in render(fh, color):
                print(out)
        return 0
    cmd = ["ssh", "-o", "BatchMode=yes", VM, f"sudo tail -n0 -F {LOG}"]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace") as proc:
        try:
            for out in render(proc.stdout, color):  # type: ignore[arg-type]
                print(out, flush=True)
        except KeyboardInterrupt:
            proc.terminate()
    return 0


if __name__ == "__main__":
    sys.exit(main())
