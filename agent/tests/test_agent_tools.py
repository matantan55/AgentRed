"""
test_agent_tools.py — Unit tests for agent/agent_tools.py.

These tests do NOT require a live C2 server connection. They test the
tool registry, dispatch logic, and confirmation guard in isolation.

Run with:
    python3 -m unittest agent/tests/test_agent_tools.py
or from the repo root:
    python3 -m unittest discover -s agent/tests -p "test_agent_tools.py"
"""

import os
import sys
import unittest

# Ensure repo root is on sys.path so agent_tools and c2core resolve.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import agent.agent_tools as at


# ---------------------------------------------------------------------------
# tool_catalog() tests
# ---------------------------------------------------------------------------

class TestToolCatalog(unittest.TestCase):
    """tool_catalog() should return a non-empty list with consistent structure."""

    def setUp(self):
        self.catalog = at.tool_catalog()

    def test_catalog_is_nonempty(self):
        self.assertIsInstance(self.catalog, list)
        self.assertGreater(len(self.catalog), 0,
                           "tool_catalog() must return at least one tool")

    def test_catalog_entries_have_required_keys(self):
        required = {"name", "description", "params", "destructive", "requires"}
        for entry in self.catalog:
            missing = required - set(entry.keys())
            self.assertFalse(missing,
                             f"Tool entry {entry.get('name')!r} is missing keys: {missing}")

    def test_catalog_names_are_strings(self):
        for entry in self.catalog:
            self.assertIsInstance(entry["name"], str)
            self.assertTrue(entry["name"],
                            "Tool name must be a non-empty string")

    def test_catalog_descriptions_are_strings(self):
        for entry in self.catalog:
            self.assertIsInstance(entry["description"], str,
                                  f"Description for {entry['name']!r} is not a string")

    def test_catalog_destructive_is_bool(self):
        for entry in self.catalog:
            self.assertIsInstance(entry["destructive"], bool,
                                  f"'destructive' for {entry['name']!r} must be bool")

    def test_catalog_params_is_dict(self):
        for entry in self.catalog:
            self.assertIsInstance(entry["params"], dict,
                                  f"'params' for {entry['name']!r} must be dict")

    def test_catalog_contains_known_tools(self):
        names = {e["name"] for e in self.catalog}
        expected = {"sysinfo", "processes", "top_cpu", "top_mem",
                    "network", "reg_read", "reg_list_keys", "reg_write"}
        for tool_name in expected:
            self.assertIn(tool_name, names,
                          f"Expected tool {tool_name!r} not found in catalog")


# ---------------------------------------------------------------------------
# REGISTRY integrity tests
# ---------------------------------------------------------------------------

class TestRegistry(unittest.TestCase):
    """Every Tool in REGISTRY must have the required attributes."""

    def test_all_tools_have_required_attributes(self):
        required_attrs = ("name", "description", "params", "fn", "destructive", "needs")
        for name, tool_obj in at.REGISTRY.items():
            for attr in required_attrs:
                self.assertTrue(hasattr(tool_obj, attr),
                                f"Tool {name!r} is missing attribute {attr!r}")

    def test_all_tools_fn_is_callable(self):
        for name, tool_obj in at.REGISTRY.items():
            self.assertTrue(callable(tool_obj.fn),
                            f"Tool {name!r} has a non-callable fn attribute")

    def test_registry_keys_match_tool_names(self):
        for key, tool_obj in at.REGISTRY.items():
            self.assertEqual(key, tool_obj.name,
                             f"Registry key {key!r} doesn't match tool.name {tool_obj.name!r}")

    def test_destructive_tools_have_bool_flag(self):
        for name, tool_obj in at.REGISTRY.items():
            self.assertIsInstance(tool_obj.destructive, bool,
                                  f"Tool {name!r}.destructive must be bool")

    def test_known_destructive_tools_flagged_correctly(self):
        """Spot-check that known mutating tools are marked destructive=True."""
        for tool_name in ("reg_write", "reg_delete_value", "shell_open",
                          "file_send", "shell_kill", "reg_create_key"):
            if tool_name in at.REGISTRY:
                self.assertTrue(at.REGISTRY[tool_name].destructive,
                                f"{tool_name!r} should be destructive=True")

    def test_known_readonly_tools_not_destructive(self):
        """Read-only tools must NOT be marked destructive."""
        for tool_name in ("sysinfo", "processes", "top_cpu", "top_mem",
                          "network", "reg_read", "reg_list_keys"):
            if tool_name in at.REGISTRY:
                self.assertFalse(at.REGISTRY[tool_name].destructive,
                                 f"{tool_name!r} should be destructive=False")


# ---------------------------------------------------------------------------
# run_tool() — unknown tool name
# ---------------------------------------------------------------------------

class TestRunToolUnknown(unittest.TestCase):
    """run_tool() with an unknown tool name must return a well-formed error dict."""

    def test_unknown_tool_returns_error_status(self):
        result = at.run_tool("__no_such_tool__")
        self.assertEqual(result.get("status"), "error",
                         f"Expected status=error, got: {result}")

    def test_unknown_tool_message_contains_name(self):
        result = at.run_tool("__no_such_tool__")
        self.assertIn("__no_such_tool__", result.get("message", ""))

    def test_unknown_tool_includes_available_list(self):
        result = at.run_tool("__no_such_tool__")
        self.assertIn("available", result,
                      "Error response for unknown tool should include 'available' key")
        self.assertIsInstance(result["available"], list)
        self.assertGreater(len(result["available"]), 0)


# ---------------------------------------------------------------------------
# run_tool() — destructive tool without confirm
# ---------------------------------------------------------------------------

class TestRunToolDestructiveGuard(unittest.TestCase):
    """
    Calling a destructive tool without confirm=True (or confirm in args) must
    return status='needs_confirmation', not execute the tool function.
    """

    def _get_a_destructive_tool(self) -> str:
        """Return the name of any destructive tool present in the registry."""
        for name, t in at.REGISTRY.items():
            if t.destructive:
                return name
        self.skipTest("No destructive tools found in registry")

    def test_destructive_without_confirm_returns_needs_confirmation(self):
        name = self._get_a_destructive_tool()
        result = at.run_tool(name, {})
        self.assertEqual(result.get("status"), "needs_confirmation",
                         f"Expected needs_confirmation for {name!r} without confirm, "
                         f"got: {result}")

    def test_destructive_message_mentions_tool(self):
        name = self._get_a_destructive_tool()
        result = at.run_tool(name, {})
        self.assertIn(name, result.get("message", ""),
                      "needs_confirmation message should reference the tool name")

    def test_destructive_with_confirm_true_in_args_bypasses_guard(self):
        """Passing confirm=True inside the args dict bypasses the guard."""
        name = self._get_a_destructive_tool()
        result = at.run_tool(name, {"confirm": True})
        # The guard is bypassed; the tool will likely fail (no server connection)
        # but it must NOT return needs_confirmation.
        self.assertNotEqual(result.get("status"), "needs_confirmation",
                            f"confirm=True in args should bypass the guard for {name!r}")

    def test_destructive_with_confirm_kwarg_bypasses_guard(self):
        """Passing confirm=True as a keyword argument also bypasses the guard."""
        name = self._get_a_destructive_tool()
        result = at.run_tool(name, {}, confirm=True)
        self.assertNotEqual(result.get("status"), "needs_confirmation",
                            f"confirm=True kwarg should bypass the guard for {name!r}")

    def test_all_destructive_tools_guard_consistently(self):
        """Every destructive tool must refuse without confirm."""
        for name, t in at.REGISTRY.items():
            if not t.destructive:
                continue
            result = at.run_tool(name, {})
            self.assertEqual(
                result.get("status"), "needs_confirmation",
                f"Destructive tool {name!r} did not return needs_confirmation "
                f"(got {result.get('status')!r})"
            )


# ---------------------------------------------------------------------------
# run_tool() — shell-dependent tools without an open channel
# ---------------------------------------------------------------------------

class TestRunToolShellGuard(unittest.TestCase):
    """
    Tools that require an open shell channel should return an error (not
    needs_confirmation) when no shell is open, even if confirm=True is passed.
    """

    def test_shell_exec_without_open_channel(self):
        # Ensure no shell is open (module-level state)
        at._shell = None
        result = at.run_tool("shell_exec", {"command": "whoami"}, confirm=True)
        self.assertEqual(result.get("status"), "error")
        self.assertIn("shell", result.get("message", "").lower())

    def test_file_read_without_open_channel(self):
        at._shell = None
        result = at.run_tool("file_read",
                             {"path": "C:\\Windows\\System32\\drivers\\etc\\hosts"},
                             confirm=True)
        self.assertEqual(result.get("status"), "error")


if __name__ == "__main__":
    unittest.main()
