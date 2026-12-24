# SPDX-License-Identifier: BSD-3-Clause
"""T15 adaptive response hook, packaged as a Cowrie *output plugin* (no change to Cowrie's own files).

Install: copy to ``<cowrie>/src/cowrie/output/t15adaptive.py`` and add to ``etc/cowrie.cfg``::

    [output_t15adaptive]
    enabled = true
    sidecar_host = 192.168.56.1
    sidecar_port = 7070
    timeout_ms = 50
    tarpit_delay_sec = 1.5
    tcp_nodelay = true      # TCP_NODELAY on the sidecar socket and on the SSH client socket (default true)
    timing_log = true       # also write a t15.timing event per command (latency investigation)

Cowrie imports ``cowrie.output.<name>`` for every enabled ``[output_<name>]`` section. On start this
plugin wraps ``HoneyPotBaseProtocol.lineReceived``: for each line typed at the interactive shell it
asks the decision sidecar (on the host, over the host-only network) what to do, with a hard timeout.
Any failure, timeout or unknown action -> ``static_default`` (stock Cowrie behaviour), logged as
``t15.decision`` with ``failopen`` set. Actions only ever affect the *current* session.

Nothing here blocks the Twisted reactor: the delay uses ``reactor.callLater`` and the sidecar call is a
non-blocking, timeout-bounded Deferred.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

from twisted.internet import defer, reactor
from twisted.internet.endpoints import TCP4ClientEndpoint
from twisted.internet.protocol import Factory
from twisted.logger import Logger
from twisted.protocols.basic import LineOnlyReceiver

import cowrie.core.output
from cowrie.core.config import CowrieConfig

LAB_NET = ipaddress.ip_network("192.168.56.0/24")  # keep in sync with lab.network_cidr
ACTIONS = ("static_default", "tarpit_delay", "mock_rich_output", "early_terminate")
MAX_EVENTS_PER_SESSION = 400

# Rich, fully synthetic outputs for common recon commands (no data from any real machine).
MOCK_OUTPUTS: dict[str, str] = {
    "uname -a": "Linux svr04 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n",
    "uname": "Linux\n",
    "id": "uid=0(root) gid=0(root) groups=0(root)\n",
    "whoami": "root\n",
    "ps": "    PID TTY          TIME CMD\n      1 ?        00:00:03 systemd\n    412 ?        00:00:00 sshd\n    655 ?        00:00:01 mysqld\n    781 ?        00:00:00 nginx\n   1204 pts/0    00:00:00 bash\n",
    "ps aux": "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1 167612 11832 ?        Ss   Nov14   0:03 /sbin/init\nroot       412  0.0  0.0  15420  7040 ?        Ss   Nov14   0:00 /usr/sbin/sshd -D\nmysql      655  0.1  4.2 1823412 342100 ?      Ssl  Nov14   1:02 /usr/sbin/mysqld\nwww-data   781  0.0  0.2  55240  8120 ?        S    Nov14   0:00 nginx: worker process\nroot      1204  0.0  0.0   8312  5120 pts/0    Ss   10:02   0:00 -bash\n",
    "ifconfig": "ens3: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)\n        RX packets 184233  bytes 201334512 (201.3 MB)\n        TX packets 99120  bytes 12033411 (12.0 MB)\n",
    "ip a": "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: ens3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n    inet 10.0.2.15/24 brd 10.0.2.255 scope global ens3\n",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nmysql:x:106:112:MySQL Server,,,:/nonexistent:/bin/false\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\nsshd:x:109:65534::/run/sshd:/usr/sbin/nologin\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n",
    "df -h": "Filesystem      Size  Used Avail Use% Mounted on\n/dev/vda1        40G   18G   20G  48% /\ntmpfs           2.0G     0  2.0G   0% /dev/shm\n/dev/vdb1       200G  122G   68G  65% /var/lib/mysql\n",
    "free -m": "               total        used        free      shared  buff/cache   available\nMem:            3951        1810         412          18        1728        1930\nSwap:           2047         120        1927\n",
    "ls -la": "total 52\ndrwx------  6 root root 4096 Dec  1 09:12 .\ndrwxr-xr-x 19 root root 4096 Nov 14 08:01 ..\n-rw-------  1 root root 2211 Dec  1 09:12 .bash_history\n-rw-r--r--  1 root root 3106 Oct 15  2021 .bashrc\ndrwx------  2 root root 4096 Nov 14 08:05 .ssh\ndrwxr-xr-x  3 root root 4096 Nov 20 11:40 backups\n-rw-r--r--  1 root root  412 Nov 20 11:41 db_dump.sql.gz.note\n",
}


def _norm(cmd: str) -> str:
    return " ".join(cmd.split())


class _SidecarProtocol(LineOnlyReceiver):
    delimiter = b"\n"
    MAX_LENGTH = 1 << 22

    def __init__(self, owner: "SidecarClient") -> None:
        self.owner = owner

    def connectionMade(self) -> None:
        self.owner.proto = self
        if self.owner.nodelay:
            try:
                self.transport.setTcpNoDelay(True)
            except Exception:
                pass

    def lineReceived(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
            d = self.owner.pending.pop(msg.get("id"), None)
        except Exception:
            return
        if d is not None and not d.called:
            d.callback(msg)

    def connectionLost(self, reason: Any = None) -> None:
        if self.owner.proto is self:
            self.owner.proto = None
            reactor.callLater(0.5, self.owner._connect)  # eager reconnect: no request pays for it
        for d in list(self.owner.pending.values()):
            if not d.called:
                d.errback(ConnectionError("sidecar connection lost"))
        self.owner.pending.clear()


class SidecarClient:
    """One persistent, non-blocking TCP connection; reconnects lazily (at most once a second)."""

    def __init__(self, host: str, port: int, nodelay: bool = True) -> None:
        self.host, self.port = host, port
        self.nodelay = nodelay
        self.proto: _SidecarProtocol | None = None
        self.pending: dict[int, defer.Deferred] = {}
        self._next_id = 0
        self._connecting = False
        self._last_attempt = 0.0

    def _connect(self) -> None:
        now = time.monotonic()
        if self._connecting or now - self._last_attempt < 1.0:
            return
        self._connecting, self._last_attempt = True, now
        factory = Factory.forProtocol(lambda: _SidecarProtocol(self))
        d = TCP4ClientEndpoint(reactor, self.host, self.port, timeout=1).connect(factory)

        def done(r: Any) -> None:
            self._connecting = False
            if self.proto is None:  # connect failed: keep trying, quietly
                reactor.callLater(1.0, self._connect)

        d.addCallbacks(lambda r: done(r), lambda f: done(f))

    def ask(self, session: str, events: list[dict[str, Any]], timeout: float) -> defer.Deferred:
        if self.proto is None:
            self._connect()
            return defer.fail(ConnectionError("sidecar not connected"))
        self._next_id += 1
        rid = self._next_id
        d: defer.Deferred = defer.Deferred()
        self.pending[rid] = d
        payload = json.dumps({"id": rid, "session": session, "events": events}, separators=(",", ":"), default=str)
        self.proto.sendLine(payload.encode())
        d.addTimeout(timeout, reactor)
        d.addErrback(self._drop, rid)
        return d

    def reset(self) -> None:
        """A request timed out: the connection may be dead (e.g. after a VM snapshot restore)."""
        if self.proto is not None:
            self.proto.transport.abortConnection()

    def _drop(self, failure: Any, rid: int) -> Any:
        self.pending.pop(rid, None)
        return failure


class Output(cowrie.core.output.Output):
    """Buffers each session's events and installs the lineReceived wrapper."""

    _log = Logger()

    def start(self) -> None:
        sec = "output_t15adaptive"
        self.host = CowrieConfig.get(sec, "sidecar_host", fallback="192.168.56.1")
        self.port = CowrieConfig.getint(sec, "sidecar_port", fallback=7070)
        self.timeout = CowrieConfig.getint(sec, "timeout_ms", fallback=50) / 1000.0
        self.tarpit = CowrieConfig.getfloat(sec, "tarpit_delay_sec", fallback=1.5)
        self.nodelay = CowrieConfig.getboolean(sec, "tcp_nodelay", fallback=True)
        self.timing = CowrieConfig.getboolean(sec, "timing_log", fallback=True)
        self.buffers: dict[str, list[dict[str, Any]]] = {}
        if ipaddress.ip_address(self.host) not in LAB_NET:
            self._log.error("t15adaptive: sidecar_host {h} is outside {n}; hook disabled", h=self.host, n=LAB_NET)
            return
        self.client = SidecarClient(self.host, self.port, self.nodelay)
        self.client._connect()
        _install(self)
        self._log.info("t15adaptive: hook active, sidecar {h}:{p}, timeout {t}s", h=self.host, p=self.port, t=self.timeout)

    def stop(self) -> None:
        _uninstall()

    def write(self, event: dict[str, Any]) -> None:
        eid = str(event.get("eventid", ""))
        sid = event.get("session")
        if not sid or eid.startswith("t15."):
            return
        if eid == "cowrie.session.closed":
            self.buffers.pop(sid, None)
            return
        buf = self.buffers.setdefault(sid, [])
        if len(buf) < MAX_EVENTS_PER_SESSION:
            ev = {k: v for k, v in event.items() if k not in ("system", "time", "uuid")}
            buf.append(ev)


# --------------------------------------------------------------------------- hook wiring
_ORIG: Any = None
_HOOK: Output | None = None


def _install(hook: Output) -> None:
    global _ORIG, _HOOK
    from cowrie.shell import protocol

    _HOOK = hook
    if _ORIG is not None:
        return
    _ORIG = protocol.HoneyPotBaseProtocol.lineReceived

    def patched(self: Any, line: bytes) -> None:
        if _HOOK is None or not _at_shell_prompt(self):
            return _ORIG(self, line)
        text = line.decode("utf8", errors="replace")
        if not text.strip():
            return _ORIG(self, line)
        queue = self.__dict__.setdefault("_t15_queue", deque())
        if _HOOK.nodelay and not self.__dict__.get("_t15_nodelay_done"):
            self._t15_nodelay_done = True
            self._t15_nodelay_ok = _ssh_nodelay(self)
        queue.append((line, text, time.perf_counter()))
        if not self.__dict__.get("_t15_busy"):
            _next(self)

    protocol.HoneyPotBaseProtocol.lineReceived = patched


def _uninstall() -> None:
    global _ORIG, _HOOK
    if _ORIG is not None:
        from cowrie.shell import protocol

        protocol.HoneyPotBaseProtocol.lineReceived = _ORIG
    _ORIG = _HOOK = None


def _ssh_nodelay(proto: Any) -> bool:
    """TCP_NODELAY on the attacker-facing SSH socket (Twisted leaves Nagle on by default)."""
    try:
        proto.terminal.transport.session.conn.transport.transport.setTcpNoDelay(True)
        return True
    except Exception:
        return False


def _at_shell_prompt(proto: Any) -> bool:
    from cowrie.shell.honeypot import HoneyPotShell

    stack = getattr(proto, "cmdstack", None)
    return bool(stack) and isinstance(stack[-1], HoneyPotShell) and getattr(stack[-1], "interactive", False)


def _next(proto: Any) -> None:
    queue = proto._t15_queue
    if not queue:
        proto._t15_busy = False
        return
    proto._t15_busy = True
    line, text, t_in = queue.popleft()
    hook = _HOOK
    if hook is None:
        _ORIG(proto, line)
        return _next(proto)
    sid = str(proto.events.identity.get("session", ""))
    synthetic = {
        "eventid": "cowrie.command.input", "session": sid, "input": text, "message": f"CMD: {text}",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "src_ip": proto.events.identity.get("src_ip"),
    }
    events = list(hook.buffers.get(sid, [])) + [synthetic]
    t0 = time.perf_counter()
    t_queue = (t0 - t_in) * 1000.0  # time spent in the hook before the sidecar request left
    d = hook.client.ask(sid, events, hook.timeout)

    def got(msg: dict[str, Any]) -> None:
        rtt = (time.perf_counter() - t0) * 1000.0
        if not msg.get("ok"):
            return _act(proto, line, text, "static_default", None, rtt, f"sidecar_error:{msg.get('error', '')[:60]}", t_in, t_queue)
        dec = msg["decision"]
        action = dec.get("action") if dec.get("action") in ACTIONS else "static_default"
        _act(proto, line, text, action, dec, rtt, "" if action == dec.get("action") else "unknown_action", t_in, t_queue)

    def failed(f: Any) -> None:
        rtt = (time.perf_counter() - t0) * 1000.0
        if isinstance(f.value, defer.TimeoutError):
            hook.client.reset()
        _act(proto, line, text, "static_default", None, rtt, type(f.value).__name__, t_in, t_queue)

    d.addCallbacks(got, failed)


def _act(proto: Any, line: bytes, text: str, action: str, dec: dict[str, Any] | None, rtt_ms: float, failopen: str,
         t_in: float = 0.0, t_queue_ms: float = 0.0) -> None:
    hook = _HOOK
    applied = action
    if proto._process_ended or proto.terminal is None or proto.terminal.transport is None:
        proto._t15_queue.clear()
        proto._t15_busy = False
        return
    mock = MOCK_OUTPUTS.get(_norm(text)) if action == "mock_rich_output" else None
    if action == "mock_rich_output" and mock is None:
        applied = "static_default"  # no mock for this command: run it normally
    proto.events.dispatch(
        "t15.decision", "T15 decision: %(action)s",
        action=action, applied=applied, failopen=failopen, rtt_ms=round(rtt_ms, 3),
        predicted_label=(dec or {}).get("predicted_label"), confidence=(dec or {}).get("confidence"),
        engine_ms=(dec or {}).get("total_e2e_ms"), guard=(dec or {}).get("guard"), policy_name=(dec or {}).get("policy_name"),
        tarpit_delay_sec=hook.tarpit if applied == "tarpit_delay" else 0.0, command=text,
    )

    t_act = time.perf_counter()

    def timing(orig_ms: float) -> None:
        if hook.timing:
            proto.events.dispatch(
                "t15.timing", "T15 timing: %(command)s", command=text, applied=applied,
                queue_ms=round(t_queue_ms, 3), sidecar_rtt_ms=round(rtt_ms, 3), orig_ms=round(orig_ms, 3),
                hook_total_ms=round((time.perf_counter() - t_in) * 1000.0, 3),
                nodelay_ssh=bool(proto.__dict__.get("_t15_nodelay_ok")),
            )

    def run_original() -> None:
        t1 = time.perf_counter()
        try:
            if not proto._process_ended and proto.terminal is not None and proto.terminal.transport is not None:
                _ORIG(proto, line)
        finally:
            timing((time.perf_counter() - t1) * 1000.0)
            _next(proto)

    if applied == "early_terminate":
        proto.events.dispatch("cowrie.command.input", "CMD: %(input)s", input=text)
        proto._t15_queue.clear()
        proto._t15_busy = False
        proto.end_process(0)
    elif applied == "tarpit_delay":
        reactor.callLater(hook.tarpit, run_original)
    elif applied == "mock_rich_output" and mock is not None:
        proto.events.dispatch("cowrie.command.input", "CMD: %(input)s", input=text)
        proto.terminal.write(mock.encode())
        proto.cmdstack[-1].showPrompt()
        timing((time.perf_counter() - t_act) * 1000.0)
        _next(proto)
    else:
        run_original()
