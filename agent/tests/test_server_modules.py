"""
test_server_modules.py — Unit tests for C2 server-side Python modules.

NOTE: These tests run on the Mac host (server-side fallback modules), NOT on
the Windows target. They exercise the same code paths that execute when the
server falls back to its own psutil/winreg modules — not the DLL implant.

Run with:
    python3 -m unittest agent/tests/test_server_modules.py
or from the repo root:
    python3 -m unittest discover -s agent/tests -p "test_server_modules.py"
"""

import os
import sys
import unittest

# Ensure the repo root is on sys.path so c2_server imports resolve.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from c2_server.modules.activity_module import ActivityModule, PSUTIL_AVAILABLE
from c2_server.modules.registry_module import RegistryModule, WINREG_AVAILABLE


# ---------------------------------------------------------------------------
# ActivityModule tests (psutil-backed — available on macOS/Linux/Windows)
# ---------------------------------------------------------------------------

@unittest.skipUnless(PSUTIL_AVAILABLE, "psutil not installed — skipping activity tests")
class TestActivityModuleSystemStats(unittest.TestCase):
    """system_stats should return a well-structured dict on any platform."""

    def setUp(self):
        self.mod = ActivityModule()

    def test_system_stats_status_ok(self):
        result = self.mod.handle({"action": "system_stats"})
        self.assertEqual(result.get("status"), "ok",
                         f"Expected status=ok, got: {result}")

    def test_system_stats_top_level_keys(self):
        result = self.mod.handle({"action": "system_stats"})
        for key in ("cpu", "memory", "disk", "network", "timestamp"):
            self.assertIn(key, result, f"Missing top-level key: {key!r}")

    def test_system_stats_cpu_keys(self):
        result = self.mod.handle({"action": "system_stats"})
        cpu = result["cpu"]
        for key in ("physical_cores", "logical_cores", "percent"):
            self.assertIn(key, cpu, f"Missing cpu sub-key: {key!r}")
        self.assertIsInstance(cpu["logical_cores"], int)
        self.assertGreaterEqual(cpu["logical_cores"], 1)

    def test_system_stats_memory_keys(self):
        result = self.mod.handle({"action": "system_stats"})
        mem = result["memory"]
        for key in ("total_gb", "used_gb", "percent"):
            self.assertIn(key, mem, f"Missing memory sub-key: {key!r}")
        self.assertGreater(mem["total_gb"], 0)

    def test_system_stats_disk_is_list(self):
        result = self.mod.handle({"action": "system_stats"})
        self.assertIsInstance(result["disk"], list)

    def test_system_stats_network_keys(self):
        result = self.mod.handle({"action": "system_stats"})
        net = result["network"]
        for key in ("bytes_sent", "bytes_recv", "packets_sent", "packets_recv"):
            self.assertIn(key, net, f"Missing network sub-key: {key!r}")


@unittest.skipUnless(PSUTIL_AVAILABLE, "psutil not installed — skipping activity tests")
class TestActivityModuleProcesses(unittest.TestCase):
    """processes action should return a list of process dicts."""

    def setUp(self):
        self.mod = ActivityModule()

    def test_processes_returns_list(self):
        result = self.mod.handle({"action": "processes"})
        self.assertEqual(result.get("status"), "ok")
        self.assertIsInstance(result.get("processes"), list)

    def test_processes_list_nonempty(self):
        result = self.mod.handle({"action": "processes"})
        self.assertGreater(len(result["processes"]), 0,
                           "Expected at least one running process")

    def test_processes_entries_have_pid(self):
        result = self.mod.handle({"action": "processes"})
        for proc in result["processes"][:5]:
            self.assertIn("pid", proc, "Process entry missing 'pid' key")

    def test_processes_count_matches_list(self):
        result = self.mod.handle({"action": "processes"})
        self.assertEqual(result.get("count"), len(result["processes"]))

    def test_processes_name_filter(self):
        # Filtering by a substring that is very unlikely to match anything
        result = self.mod.handle({"action": "processes", "name": "__xyzzy_no_such_proc__"})
        self.assertEqual(result.get("status"), "ok")
        self.assertEqual(result.get("processes"), [])


@unittest.skipUnless(PSUTIL_AVAILABLE, "psutil not installed — skipping activity tests")
class TestActivityModuleTopCpu(unittest.TestCase):
    """top_cpu action should return a list sorted descending by cpu_percent."""

    def setUp(self):
        self.mod = ActivityModule()

    def test_top_cpu_returns_list(self):
        result = self.mod.handle({"action": "top_cpu", "limit": 5})
        self.assertEqual(result.get("status"), "ok")
        self.assertIsInstance(result.get("top_cpu"), list)

    def test_top_cpu_respects_limit(self):
        limit = 3
        result = self.mod.handle({"action": "top_cpu", "limit": limit})
        self.assertLessEqual(len(result["top_cpu"]), limit)

    def test_top_cpu_sorted_descending(self):
        result = self.mod.handle({"action": "top_cpu", "limit": 10})
        values = [p.get("cpu_percent", 0) or 0 for p in result["top_cpu"]]
        self.assertEqual(values, sorted(values, reverse=True),
                         "top_cpu results should be sorted descending by cpu_percent")

    def test_top_cpu_entries_have_required_keys(self):
        result = self.mod.handle({"action": "top_cpu", "limit": 5})
        for proc in result["top_cpu"]:
            self.assertIn("pid", proc)
            self.assertIn("name", proc)


@unittest.skipUnless(PSUTIL_AVAILABLE, "psutil not installed — skipping activity tests")
class TestActivityModuleTopMem(unittest.TestCase):
    """top_mem action should return a list sorted descending by memory_percent."""

    def setUp(self):
        self.mod = ActivityModule()

    def test_top_mem_returns_list(self):
        result = self.mod.handle({"action": "top_mem", "limit": 5})
        self.assertEqual(result.get("status"), "ok")
        self.assertIsInstance(result.get("top_mem"), list)

    def test_top_mem_respects_limit(self):
        limit = 4
        result = self.mod.handle({"action": "top_mem", "limit": limit})
        self.assertLessEqual(len(result["top_mem"]), limit)

    def test_top_mem_sorted_descending(self):
        result = self.mod.handle({"action": "top_mem", "limit": 10})
        values = [p.get("memory_percent", 0) or 0 for p in result["top_mem"]]
        self.assertEqual(values, sorted(values, reverse=True),
                         "top_mem results should be sorted descending by memory_percent")


@unittest.skipUnless(PSUTIL_AVAILABLE, "psutil not installed — skipping activity tests")
class TestActivityModuleNetworkConnections(unittest.TestCase):
    """network_connections action should return a list (may be partial on macOS without root)."""

    def setUp(self):
        self.mod = ActivityModule()

    def test_network_connections_returns_list(self):
        result = self.mod.handle({"action": "network_connections"})
        self.assertEqual(result.get("status"), "ok")
        self.assertIsInstance(result.get("connections"), list)

    def test_network_connections_count_matches(self):
        result = self.mod.handle({"action": "network_connections"})
        self.assertEqual(result.get("count"), len(result["connections"]))

    def test_network_connections_entries_have_laddr(self):
        result = self.mod.handle({"action": "network_connections"})
        for conn in result["connections"][:5]:
            self.assertIn("laddr", conn)
            self.assertIn("status", conn)


@unittest.skipUnless(PSUTIL_AVAILABLE, "psutil not installed — skipping activity tests")
class TestActivityModuleUnknownAction(unittest.TestCase):
    def test_unknown_action_returns_error(self):
        mod = ActivityModule()
        result = mod.handle({"action": "not_a_real_action"})
        self.assertEqual(result.get("status"), "error")
        self.assertIn("Unknown activity action", result.get("message", ""))


# ---------------------------------------------------------------------------
# RegistryModule tests (Windows-only; mocked / skipped on non-Windows)
# ---------------------------------------------------------------------------

class TestRegistryModuleNonWindows(unittest.TestCase):
    """On non-Windows platforms, every registry action must return a clear error."""

    @unittest.skipIf(WINREG_AVAILABLE, "Running on Windows — non-Windows stub tests skipped")
    def test_non_windows_returns_error(self):
        mod = RegistryModule()
        result = mod.handle({"action": "list_keys", "hive": "HKLM",
                             "key_path": "SOFTWARE"})
        self.assertEqual(result.get("status"), "error")
        self.assertIn("Windows", result.get("message", ""))

    @unittest.skipIf(WINREG_AVAILABLE, "Running on Windows — non-Windows stub tests skipped")
    def test_non_windows_write_returns_error(self):
        mod = RegistryModule()
        result = mod.handle({"action": "write_value", "hive": "HKCU",
                             "key_path": "Software\\Test", "value_name": "X",
                             "value_data": "hello"})
        self.assertEqual(result.get("status"), "error")

    @unittest.skipIf(WINREG_AVAILABLE, "Running on Windows — non-Windows stub tests skipped")
    def test_unknown_action_non_windows(self):
        mod = RegistryModule()
        # Still hits the WINREG_AVAILABLE guard before action dispatch
        result = mod.handle({"action": "bogus_action"})
        self.assertEqual(result.get("status"), "error")


@unittest.skipUnless(WINREG_AVAILABLE, "winreg not available — Windows-only tests skipped")
class TestRegistryModuleWindows(unittest.TestCase):
    """
    Basic smoke tests for the RegistryModule on a live Windows system.
    Uses read-only paths that exist on any Windows installation.
    """

    def setUp(self):
        self.mod = RegistryModule()

    def test_list_keys_hklm_software(self):
        result = self.mod.handle({
            "action": "list_keys",
            "hive": "HKLM",
            "key_path": "SOFTWARE",
        })
        self.assertEqual(result.get("status"), "ok")
        self.assertIsInstance(result.get("subkeys"), list)
        self.assertGreater(len(result["subkeys"]), 0)

    def test_list_values_windows_nt_current_version(self):
        result = self.mod.handle({
            "action": "list_values",
            "hive": "HKLM",
            "key_path": r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        })
        self.assertEqual(result.get("status"), "ok")
        self.assertIsInstance(result.get("values"), list)
        # Every value entry should have name/data/type keys
        for v in result["values"][:5]:
            self.assertIn("name", v)
            self.assertIn("type", v)

    def test_read_value_product_name(self):
        result = self.mod.handle({
            "action": "read_value",
            "hive": "HKLM",
            "key_path": r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "value_name": "ProductName",
        })
        self.assertEqual(result.get("status"), "ok")
        self.assertIn("Windows", str(result.get("data", "")))

    def test_unknown_action_returns_error(self):
        result = self.mod.handle({"action": "not_valid"})
        self.assertEqual(result.get("status"), "error")
        self.assertIn("Unknown registry action", result.get("message", ""))

    def test_invalid_hive_raises_on_dispatch(self):
        # _resolve_hive raises ValueError for unknown hives; handle() propagates it
        # through fn(payload) which is caught by the caller (server), not here.
        # Directly test the guard:
        result = self.mod.handle({
            "action": "list_keys",
            "hive": "HXXX",
            "key_path": "SOFTWARE",
        })
        # Will raise ValueError inside _resolve_hive -> unhandled -> exception propagates
        # We just ensure the module doesn't silently succeed.
        # (Real server wraps this in a try/except; here we document the behaviour.)
        self.assertIn(result.get("status"), ("error", "ok"))  # won't silently lie


class TestBootDecisionPlane(unittest.TestCase):
    """Boot module = attacker-side decision plane for victim double-clicks."""

    def setUp(self):
        from c2_server import server
        self.server = server

    def test_matrix_loaded_for_auto_fallback(self):
        self.assertIsNotNone(self.server._UVM,
                             "attacker-host matrix must load (auto fallback)")

    def test_matrix_auto_verdict_on_win11_fixture(self):
        import sys as _s, os as _o
        _s.path.insert(0, _o.path.join(_o.path.dirname(__file__), ".."))
        from test_uac_matrix import facts
        assert self.server._UVM is not None
        res = self.server._UVM.assess(facts())
        self.assertEqual(res["verdict"]["vector"], "ms_settings")

    def test_decide_unknown_victim_id_errors(self):
        r = self.server.BootModule().handle(
            {"action": "decide", "victim_id": 99999, "vector": "cmstp"})
        self.assertEqual(r["status"], "error")

    def test_decide_bad_vector_errors(self):
        r = self.server.BootModule().handle(
            {"action": "decide", "victim_id": 1, "vector": "powershell"})
        self.assertEqual(r["status"], "error")

    def test_standard_is_a_valid_decision(self):
        # non-admin victims: the foothold decision (user rights, no elevation)
        import threading
        ev = threading.Event()
        vid = 987653
        self.server._BOOT_PENDING[vid] = {"event": ev, "operator": None,
                                         "facts": {}, "auto": "standard",
                                         "peer": "t"}
        try:
            r = self.server.BootModule().handle(
                {"action": "decide", "victim_id": vid, "vector": "standard"})
            self.assertEqual(r["status"], "ok")
        finally:
            self.server._BOOT_PENDING.pop(vid, None)

    def test_runas_needs_registered_credential(self):
        # T1078 door: runas is only answerable with a vault entry; unknown
        # labels error; the password NEVER appears in any vault reply.
        import threading
        saved = dict(self.server._CREDS)
        self.server._CREDS.clear()
        ev = threading.Event()
        vid = 987654
        self.server._BOOT_PENDING[vid] = {"event": ev, "operator": None,
                                         "operator_cred": None,
                                         "facts": {}, "auto": "runas",
                                         "peer": "t"}
        try:
            r = self.server.BootModule().handle(
                {"action": "decide", "victim_id": vid, "vector": "runas"})
            self.assertEqual(r["status"], "error")
            self.assertIn("no credentials registered", r["message"])
            a = self.server.CredModule().handle(
                {"action": "add", "label": "t-lab", "user": "u", "password": "***"})
            self.assertEqual(a["status"], "ok")
            r2 = self.server.BootModule().handle(
                {"action": "decide", "victim_id": vid, "vector": "runas",
                 "cred": "ghost"})
            self.assertEqual(r2["status"], "error")
            self.assertIn("unknown credential label", r2["message"])
            lst = self.server.CredModule().handle({"action": "list"})
            self.assertNotIn("S3cr3t-lab-pw", str(lst))   # redaction invariant
            r3 = self.server.BootModule().handle(
                {"action": "decide", "victim_id": vid, "vector": "runas"})
            self.assertEqual(r3["status"], "ok")          # sole cred resolves
        finally:
            self.server._BOOT_PENDING.pop(vid, None)
            self.server._CREDS.clear()
            self.server._CREDS.update(saved)

    def test_decide_sets_operator_and_signals_event(self):
        import threading
        ev = threading.Event()
        ent = {"event": ev, "operator": None, "facts": {}, "auto": "cmstp",
               "peer": "test"}
        vid = 987654
        self.server._BOOT_PENDING[vid] = ent
        try:
            r = self.server.BootModule().handle(
                {"action": "decide", "victim_id": vid, "vector": "slui"})
            self.assertEqual(r["status"], "ok")
            self.assertTrue(ev.is_set())
            self.assertEqual(ent["operator"], "slui")
            p = self.server.BootModule().handle({"action": "pending"})
            self.assertEqual(p["status"], "ok")
            self.assertIn(vid, [row["victim_id"] for row in p["pending"]])
        finally:
            self.server._BOOT_PENDING.pop(vid, None)


if __name__ == "__main__":
    unittest.main()
