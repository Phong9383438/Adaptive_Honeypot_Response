"""Transports: how a SessionPlan is played out.

* ``DryRunTransport`` renders a plan as Cowrie-format JSON events (no network at all).
* ``SSHTransport`` replays the plan over real SSH (paramiko) against Cowrie inside t15-lab.
  Cowrie writes its own log on the VM, so this transport returns no events; it records
  client-side facts (source port, per-command response time) in ``client_records`` instead.
"""

from __future__ import annotations

import abc
import re
import socket
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import paramiko

from src.m5_sandbox_eval.lab_traffic_gen.safety import ensure_in_lab
from src.m5_sandbox_eval.lab_traffic_gen.scenarios import SessionPlan


class Transport(abc.ABC):
    """Plays one SessionPlan and returns the Cowrie events it produced."""

    client_records: list[dict[str, Any]]

    def __init__(self) -> None:
        self.client_records = []

    @abc.abstractmethod
    def run_session(
        self, plan: SessionPlan, *, session_id: str, src_ip: str, start: datetime
    ) -> list[dict[str, Any]]: ...


class DryRunTransport(Transport):
    def __init__(self, cfg: dict[str, Any]) -> None:
        super().__init__()
        self.cfg = cfg
        self.sensor = cfg["lab"]["sensor_name"]

    def run_session(self, plan, *, session_id, src_ip, start):
        ensure_in_lab(src_ip, self.cfg)
        t = start
        events: list[dict[str, Any]] = []

        def emit(eventid: str, **fields: Any) -> None:
            events.append({
                "eventid": eventid,
                "timestamp": t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "session": session_id,
                "sensor": self.sensor,
                "src_ip": src_ip,
                **fields,
            })

        emit("cowrie.session.connect", protocol="ssh", dst_port=self.cfg["lab"]["honeypot_ssh_port"])
        for lg in plan.logins:
            t += timedelta(seconds=lg.delay)
            emit("cowrie.login.success" if lg.success else "cowrie.login.failed",
                 username=lg.username, password=lg.password)
        for st in plan.steps:
            t += timedelta(seconds=st.delay)
            emit("cowrie.command.input", input=st.command)
            if st.failed:
                emit("cowrie.command.failed", input=st.command)
            if st.download_url:
                emit("cowrie.session.file_download", url=st.download_url, shasum=st.download_sha or "")
        t += timedelta(seconds=0.3)
        emit("cowrie.session.closed", duration=round((t - start).total_seconds(), 3))
        return events


PROMPT_RE = re.compile(r"[#$]\s?$")


class SSHTransport(Transport):
    """Real SSH replay into Cowrie in t15-lab.

    Safety (all enforced in code, from ``lab.network_cidr``): the target must be inside the
    lab subnet before any socket is opened; the connected peer and the local source address
    are re-checked after connecting, so traffic that would leave through another interface
    is dropped before authentication.
    """

    def __init__(
        self,
        cfg: dict[str, Any],
        *,
        time_scale: float = 1.0,
        timeout: float = 15.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__()
        self.cfg = cfg
        self.host = ensure_in_lab(cfg["lab"]["honeypot_host"], cfg)
        self.port = int(cfg["lab"]["honeypot_ssh_port"])
        self.time_scale = float(time_scale)  # <1 compresses think-time; 0 disables sleeping
        self.timeout = float(timeout)
        self._sleep = sleep

    def _connect(self) -> socket.socket:
        ensure_in_lab(self.host, self.cfg)  # before any socket exists
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            ensure_in_lab(sock.getpeername()[0], self.cfg)
            ensure_in_lab(sock.getsockname()[0], self.cfg)
        except Exception:
            sock.close()
            raise
        return sock

    def _wait(self, seconds: float) -> None:
        if self.time_scale > 0 and seconds > 0:
            self._sleep(seconds * self.time_scale)

    def _read_until_prompt(self, chan: paramiko.Channel) -> tuple[str, bool]:
        """Return (text, prompt_seen). Blocks on recv, so latency is not quantized by polling."""
        buf, deadline = "", time.perf_counter() + self.timeout
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return buf, False
            chan.settimeout(remaining)
            try:
                data = chan.recv(65535)
            except socket.timeout:
                return buf, False
            if not data:
                return buf, False  # server closed the channel
            buf += data.decode("utf-8", errors="replace")
            if PROMPT_RE.search(buf):
                return buf, True

    def run_session(self, plan, *, session_id, src_ip, start):
        sock = self._connect()
        started = datetime.now(timezone.utc)
        rec: dict[str, Any] = {
            "session_id": session_id, "scenario": plan.scenario, "label": plan.label,
            "client_ip": sock.getsockname()[0], "src_port": sock.getsockname()[1],
            "t_start": started.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "logins": [], "commands": [], "closed_by": None,
        }
        transport = paramiko.Transport(sock)
        try:
            transport.start_client(timeout=self.timeout)
            authed = False
            for lg in plan.logins:
                self._wait(lg.delay)
                try:
                    transport.auth_password(lg.username, lg.password)
                    ok = True
                except paramiko.AuthenticationException:
                    ok = False
                rec["logins"].append({"user": lg.username, "expected": lg.success, "actual": ok})
                if ok:
                    authed = True
                    break
            if authed:
                chan = transport.open_session(timeout=self.timeout)
                chan.get_pty()
                chan.invoke_shell()
                self._read_until_prompt(chan)  # banner + first prompt
                for st in plan.steps:
                    self._wait(st.delay)
                    t0 = time.perf_counter()
                    chan.send(st.command + "\n")
                    _, prompt = self._read_until_prompt(chan)
                    ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    kind = "download" if st.download_url else ("exit" if st.command == "exit" else "shell")
                    rec["commands"].append({"command": st.command, "ms": ms if prompt else None, "kind": kind})
                    if not prompt:
                        rec["closed_by"] = "exit" if kind == "exit" else "server_or_timeout"
                        break
                try:
                    chan.close()
                except (EOFError, OSError, paramiko.SSHException):
                    pass  # server already dropped the connection (e.g. after "exit")
            rec["mismatch"] = any(l["expected"] != l["actual"] for l in rec["logins"])
        finally:
            transport.close()
        self.client_records.append(rec)
        return []


def join_labels(
    cowrie_events: list[dict[str, Any]], records: list[dict[str, Any]], *, max_skew_sec: float = 30.0
) -> tuple[dict[str, str], int]:
    """Map Cowrie session ids to labels using (client_ip, src_port) of the connect event.

    Returns (labels, n_unmatched_records). Port reuse is guarded by a timestamp window.
    """
    def ts(v: str) -> datetime:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))

    connects = [e for e in cowrie_events if e.get("eventid") == "cowrie.session.connect"]
    labels: dict[str, str] = {}
    unmatched = 0
    for r in records:
        best, best_dt = None, max_skew_sec
        for e in connects:
            if str(e.get("src_port")) != str(r["src_port"]) or e.get("src_ip") != r["client_ip"]:
                continue
            dt = abs((ts(e["timestamp"]) - ts(r["t_start"])).total_seconds())
            if dt <= best_dt:
                best, best_dt = e, dt
        if best is None:
            unmatched += 1
        else:
            labels[str(best["session"])] = r["label"]
    return labels, unmatched
