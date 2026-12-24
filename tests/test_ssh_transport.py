"""SSHTransport against a throw-away local paramiko server (no VM needed).

The lab subnet is overridden to 127.0.0.0/8 for these tests only, so the real safety gate
still runs; production config stays 192.168.56.0/24.
"""

from __future__ import annotations

import copy
import random
import socket
import threading
import unittest

import paramiko

from src.common.config import default_config
from src.m5_sandbox_eval.lab_traffic_gen.scenarios import SCENARIOS
from src.m5_sandbox_eval.lab_traffic_gen.transports import SSHTransport, join_labels

PROMPT = "root@svr04:~# "


class _FakeCowrie(paramiko.ServerInterface):
    def __init__(self):
        self.shell = threading.Event()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        return paramiko.AUTH_FAILED if password.startswith("bf-") else paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, channel):
        self.shell.set()
        return True


def _serve(listener: socket.socket, key: paramiko.PKey) -> None:
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=_session, args=(conn, key), daemon=True).start()


def _session(conn: socket.socket, key: paramiko.PKey) -> None:
    t = paramiko.Transport(conn)
    t.add_server_key(key)
    srv = _FakeCowrie()
    try:
        t.start_server(server=srv)
        chan = t.accept(5)
        if chan is None or not srv.shell.wait(5):
            return
        chan.send("Welcome\r\n" + PROMPT)
        buf = ""
        while True:
            data = chan.recv(1024)
            if not data:
                return
            buf += data.decode()
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                if line.strip() == "exit":
                    chan.close()
                    return
                chan.send(f"{line.strip()}: ok\r\n{PROMPT}")
    except Exception:
        pass
    finally:
        t.close()


class SSHTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.listener = socket.socket()
        cls.listener.bind(("127.0.0.1", 0))
        cls.listener.listen(8)
        cls.port = cls.listener.getsockname()[1]
        threading.Thread(target=_serve, args=(cls.listener, paramiko.ECDSAKey.generate()), daemon=True).start()
        cls.cfg = copy.deepcopy(default_config())
        cls.cfg["lab"].update(network_cidr="127.0.0.0/8", honeypot_host="127.0.0.1",
                              honeypot_ssh_port=cls.port, attacker_hosts=["127.0.0.2"])

    @classmethod
    def tearDownClass(cls):
        cls.listener.close()

    def _run(self, scenario: str, seed: int = 3):
        tr = SSHTransport(self.cfg, time_scale=0.0, timeout=5.0)
        plan = SCENARIOS[scenario](random.Random(seed))
        self.assertEqual(tr.run_session(plan, session_id="s", src_ip="127.0.0.2", start=None), [])
        return plan, tr.client_records[0]

    def test_human_session_records_latency_for_every_command(self):
        plan, rec = self._run("human_typing")
        self.assertFalse(rec["mismatch"])
        self.assertEqual(len(rec["commands"]), len(plan.steps) - 1 + 1)  # exit is recorded too
        shell = [c for c in rec["commands"] if c["kind"] == "shell"]
        self.assertTrue(shell and all(c["ms"] is not None and c["ms"] >= 0 for c in shell))
        self.assertEqual(rec["label"], "human_interactive")

    def test_brute_force_logins_really_fail_and_match_plan(self):
        plan, rec = self._run("brute_force")
        self.assertEqual(len(rec["logins"]), len(plan.logins))
        self.assertTrue(all(not l["actual"] for l in rec["logins"]))
        self.assertFalse(rec["mismatch"])
        self.assertEqual(rec["commands"], [])

    def test_malware_download_marked_so_latency_can_exclude_it(self):
        _, rec = self._run("malware_download")
        self.assertEqual([c["kind"] for c in rec["commands"]].count("download"), 1)

    def test_join_labels_by_source_port(self):
        _, rec = self._run("recon_scan")
        ev = [
            {"eventid": "cowrie.session.connect", "session": "abc123", "src_ip": rec["client_ip"],
             "src_port": rec["src_port"], "timestamp": rec["t_start"]},
            {"eventid": "cowrie.session.connect", "session": "other", "src_ip": rec["client_ip"],
             "src_port": rec["src_port"] + 1, "timestamp": rec["t_start"]},
        ]
        labels, unmatched = join_labels(ev, [rec])
        self.assertEqual(labels, {"abc123": "recon_scan"})
        self.assertEqual(unmatched, 0)
        _, unmatched = join_labels([], [rec])
        self.assertEqual(unmatched, 1)


if __name__ == "__main__":
    unittest.main()
