"""Tests for agent/transports.py — banner parsers, ladder ordering, the pull
channel and a FULL target_onboard run over FAKE transports. No real sockets
are dialed at any host; probe tests use loopback-safe monkeypatching only.

Run:  .venv/bin/python -m pytest agent/tests/test_transports.py -q
"""
import json
import os
import sys
from unittest import mock

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

import transports as tr                      # noqa: E402
from test_uac_matrix import facts            # noqa: E402


# ──────────────────────────── parsers (pure) ────────────────────────────
class TestParsers:
    def test_ssh_banner_windows(self):
        b = b"SSH-2.0-OpenSSH_for_Windows_9.8 WinCap\r\n"
        assert tr.parse_ssh_banner(b) == "OpenSSH_for_Windows_9.8"

    def test_ssh_banner_linux(self):
        assert tr.parse_ssh_banner(b"SSH-2.0-OpenSSH_9.2p1\r\n"
                                   ) == "OpenSSH_9.2p1"

    def test_winrm_headers(self):
        ok = (b"HTTP/1.1 404 Not Found\r\nServer: Microsoft-HTTPAPI/2.0\r\n"
              b"WWW-Authenticate: Negotiate,NTLM\r\n\r\n")
        assert tr.parse_winrm(ok) is True
        assert tr.parse_winrm(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n") is False

    def test_rdp_nla(self):
        nla = b"\x03\x00\x00\x13\x0e\xd0\x00\x7e\x01\x08\x00\x03\x00\x00\x00"
        assert "NLA" in tr.parse_rdp_cookie(nla)
        cc = b"\x03\x00\x00\x07\x03\xd0\x00\x00\x00"
        assert "confirm" in tr.parse_rdp_cookie(cc)
        assert tr.parse_rdp_cookie(b"\x03") == "closed?"

    def test_ntlm_user(self):
        assert tr.ntlm_user("lab") == "WORKGROUP\\lab"
        assert tr.ntlm_user("CORP\\alice") == "CORP\\alice"

    def test_split_share_path(self):
        assert tr._split_share_path("C:\\Users\\lab\\standalone.exe") == \
            ("C$", "Users\\lab\\standalone.exe")
        assert tr._split_share_path("\\\\1.2.3.4\\ADMIN$\\x.exe") == \
            ("ADMIN$", "x.exe")

    def test_ladder_order(self):
        p = {"open": {"22": True, "5985": True, "445": True, "135": False},
             "hints": {"winrm": True}}
        assert tr.suggest_transports(p) == ["ssh", "winrm", "wmi", "smb"]

    def test_ladder_winrm_needs_live_listener(self):
        p = {"open": {"5985": True}, "hints": {"winrm": False}}
        assert tr.suggest_transports(p) == []   # port open, no WSMan

    def test_ladder_psexec_never_auto(self):
        p = {"open": {"445": True, "135": True}, "hints": {}}
        assert "psexec" not in tr.suggest_transports(p)


# ──────────────────────────── reach_probe ───────────────────────────────
class TestReachProbe:
    def test_probe_with_faked_banners(self):
        def fake(ip, port, payload=None, wait=2.0):
            return {22: b"SSH-2.0-OpenSSH_for_Windows_9.8\r\n",
                    5985: b"HTTP/1.1 404\r\nServer: Microsoft-HTTPAPI/2.0\r\n"
                          b"WWW-Authenticate: NTLM\r\n\r\n",
                    3389: b"\x03\x00\x00\x13\x0e\xd0\x00\x7e\x01\x08\x00"
                          b"\x03\x00\x00\x00"}[port]
        with mock.patch.object(tr, "_grab_banner", side_effect=fake):
            p = tr.reach_probe("10.0.0.9", ports=(22, 5985, 3389))
        assert p["hints"]["os_guess"] == "windows"
        assert p["hints"]["winrm"] is True
        assert "NLA" in p["hints"]["rdp"]
        assert p["transports"][:2] == ["ssh", "winrm"]

    def test_probe_all_closed(self):
        with mock.patch.object(tr, "_grab_banner",
                               side_effect=OSError("refused")):
            with mock.patch.object(tr.socket, "create_connection",
                                   side_effect=OSError("refused")):
                p = tr.reach_probe("10.0.0.9", ports=(22, 445, 5985))
        assert p["transports"] == [] and not any(p["open"].values())


# ──────────────────────────── pull-channel ──────────────────────────────
class _Recorder(tr.Transport):
    name = "recorder"

    def __init__(self):
        super().__init__("127.0.0.1", "lab", "x")
        self.cmds = []
        self.puts = []

    def open(self) -> None:
        pass

    def run(self, cmd, timeout=90) -> dict:
        self.cmds.append(cmd)
        out = ""
        rc = 0
        if "whoami" in cmd:
            out = "lab-vm\\lab"
        elif "certutil" in cmd:
            out = "CERTUTIL_RAN"
        elif "if exist" in cmd:
            out = "PULLED_OK"
        return {"status": "ok", "exit_code": rc, "stdout": out, "stderr": ""}


class TestPullChannel:
    def test_pull_put_uses_certutil_and_verifies(self, tmp_path):
        exe = tmp_path / "standalone.exe"
        exe.write_bytes(b"MZ" + os.urandom(64))
        t = _Recorder()
        # base Transport.put == pull fallback
        ok = t.put(str(exe), r"C:\Users\lab\standalone.exe")
        assert ok is True
        joined = "\n".join(t.cmds)
        assert "certutil -urlcache -split -f" in joined
        assert "/standalone.exe" in joined
        assert "if not exist" in joined and "PULLED_OK" in joined
        assert "-URLCache -Delete" in joined      # cache hygiene


# ────────────────────── target_onboard over fake transport ──────────────
class _FakeWinRM(_Recorder):
    name = "winrm"

    def run(self, cmd, timeout=90) -> dict:
        if "/recon" in cmd:
            # impacket-style noise BEFORE the json proves the brace-slice
            return {"status": "ok", "exit_code": 0, "stdout":
                    "Impacket v0.12 - lab banner noise\n" + json.dumps(facts()),
                    "stderr": ""}
        if "/install" in cmd:
            return {"status": "ok", "exit_code": 0,
                    "stdout": "[install] vector: ms_settings VERIFIED High IL",
                    "stderr": ""}
        return super().run(cmd, timeout)


class TestOnboardLadder:
    def _run(self, agent_tools, probe_transports):
        probe = {"ip": "10.0.0.9",
                 "open": {k: True for k in ("5985", "445", "135")},
                 "hints": {"winrm": True},
                 "transports": probe_transports}
        made = []

        def fake_open(kind, ip, user, password, key_path, send=None):
            t = _FakeWinRM()
            t.name = kind
            made.append(kind)
            return t

        with mock.patch.object(tr, "reach_probe", return_value=probe), \
             mock.patch.object(tr, "open_transport", side_effect=fake_open):
            return agent_tools.run_tool(
                "target_onboard",
                {"host": "10.0.0.9", "username": "lab", "password": "pw",
                 "vector": "auto", "transport": "auto"}, confirm=True)

    def test_auto_ladder_picks_first_candidate(self):
        import agent_tools
        r = self._run(agent_tools, ["winrm", "wmi"])
        assert r["status"] == "ok" and r["transport_used"] == "winrm"
        assert r["steps"]["matrix"]["verdict"] == "ms_settings"
        assert r["steps"]["install"]["vector"] == "ms_settings"
        assert "VERIFIED" in r["steps"]["install"]["stdout"]

    def test_falling_ladder_records_errors(self):
        import agent_tools
        def bad(kind, *a, **k):
            if kind == "ssh":
                raise tr.TransportError("auth failed")
            t = _FakeWinRM(); t.name = kind; return t
        probe = {"ip": "h", "open": {}, "hints": {"winrm": True},
                 "transports": ["ssh", "wmi"]}
        with mock.patch.object(tr, "reach_probe", return_value=probe), \
             mock.patch.object(tr, "open_transport", side_effect=bad):
            r = agent_tools.run_tool("target_onboard",
                                     {"host": "h", "username": "lab",
                                      "password": "pw"}, confirm=True)
        assert r["transport_used"] == "wmi"
        assert "ssh" in r["steps"]["ladder_fell_through"]

    def test_no_transport_no_dial(self):
        import agent_tools
        with mock.patch.object(tr, "reach_probe",
                               return_value={"ip": "h", "open": {},
                                             "hints": {}, "transports": []}):
            r = agent_tools.run_tool("target_onboard",
                                      {"host": "h", "username": "lab"},
                                      confirm=True)
        assert r["status"] == "error" and r["stage"] == "probe"
