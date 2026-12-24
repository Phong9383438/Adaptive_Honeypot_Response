"""Transports: how a SessionPlan is played out.

* ``DryRunTransport`` renders a plan as Cowrie-format JSON events (no network at all).
* ``SSHTransport`` is the seam for real SSH into Cowrie inside t15-lab (not implemented
  yet); it already enforces the lab safety gate so the future implementation can't skip it.
"""

from __future__ import annotations

import abc
from datetime import datetime, timedelta, timezone
from typing import Any

from src.m5_sandbox_eval.lab_traffic_gen.safety import ensure_in_lab
from src.m5_sandbox_eval.lab_traffic_gen.scenarios import SessionPlan


class Transport(abc.ABC):
    """Plays one SessionPlan and returns the Cowrie events it produced."""

    @abc.abstractmethod
    def run_session(
        self, plan: SessionPlan, *, session_id: str, src_ip: str, start: datetime
    ) -> list[dict[str, Any]]: ...


class DryRunTransport(Transport):
    def __init__(self, cfg: dict[str, Any]) -> None:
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


class SSHTransport(Transport):
    """Placeholder for real SSH replay into the Cowrie VM (to be wired once t15-lab exists)."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.host = ensure_in_lab(cfg["lab"]["honeypot_host"], cfg)
        self.port = int(cfg["lab"]["honeypot_ssh_port"])

    def run_session(self, plan, *, session_id, src_ip, start):
        ensure_in_lab(self.host, self.cfg)
        raise NotImplementedError(
            "Real SSH mode needs the t15-lab VM; use --dry-run until then. "
            "Implement with an SSH client that connects only to self.host:self.port."
        )
