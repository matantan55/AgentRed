"""TUI-level victim_checkin test: REAL server.py + REAL OperatorApp pilot +
a scripted boot client. Asserts (1) the check-in alert renders on the
operator screen with no task typed (idle poller), (2) it renders EXACTLY
once despite repeated event-buffer polling (dedupe).

Run:  ../.venv/bin/python tests/manual_tui_checkin.py   (needs nothing else)
"""
import asyncio
import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.dirname(HERE), ROOT, HERE]

PORT, TOK = "14502", "tuicheckin-e2e"

srv = subprocess.Popen(
    [".venv/bin/python", "c2_server/server.py", "--token", TOK,
     "--host", "127.0.0.1", "--port", PORT],
    cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    env={**os.environ, "BOOT_DECIDE_WINDOW": "30", "C2_AUTH_TOKEN": ""})
loop = None


async def wait_until(pilot, pred, to=25, what="condition"):
    end = loop.time() + to
    while loop.time() < end:
        await pilot.pause(0.25)
        if pred():
            return True
    return False


async def main():
    global loop
    loop = asyncio.get_running_loop()
    time.sleep(1.2)
    import agent_tui as T
    from test_uac_matrix import facts

    cfg = T.build_cfg(["--host", "127.0.0.1", "--port", PORT, "--token", TOK,
                       "--provider", "local", "--model", "unused-no-task",
                       "--base-url", "http://127.0.0.1:1/v1"])
    app = T.OperatorApp(cfg)
    async with app.run_test(size=(110, 45)) as pilot:
        assert await wait_until(pilot, lambda: any(
            k == "conn" for k, *_ in app.transcript), 10, "connected line")
        print("✓ TUI connected to real server (idle, no task typed)")

        # victim double-clicks: raw boot client with real facts
        s = socket.create_connection(("127.0.0.1", int(PORT)), timeout=10)
        s.sendall((json.dumps({"token": TOK, "role": "boot",
                               "facts": facts()}) + "\n").encode())

        ok = await wait_until(pilot, lambda: [
            ln for ln in app.transcript if ln[0] == "push"
            and "VICTIM CHECK-IN #1" in ln[1]], 20)
        assert ok, "check-in never surfaced while idle"
        print("✓ idle operator sees the 🚨 VICTIM CHECK-IN alert "
              "(within decision window)")

        # let several poll cycles pass — dedupe must hold
        await pilot.pause(8.0)
        rows = [ln for ln in app.transcript if ln[0] == "push"
                and "VICTIM CHECK-IN" in ln[1]]
        assert len(rows) == 1, f"alert duplicated {len(rows)}x"
        print("✓ alert renders EXACTLY once across repeated event polls")

        # operator answers from the SAME app instance (tool path, human gate
        # already approved state is N/A — bridge not in confirm): direct call
        import agent_tools as at
        at.connect("127.0.0.1", int(PORT), TOK)
        d = at.run_tool("victim_decision", {"victim_id": 1,
                                            "vector": "ms_settings"},
                        confirm=True)
        s.settimeout(10)
        reply = b""
        while b"\n" not in reply:
            reply += s.recv(4096)
        dec = json.loads(reply.split(b"\n", 1)[0])
        s.close()
        assert d["status"] == "ok" and dec["vector"] == "ms_settings" \
            and dec["source"] == "operator", (d, dec)
        print("✓ operator decision from TUI host reaches the victim socket:",
              dec["vector"], f"({dec['source']})")

    print("TUI_CHECKIN_TEST: PASS")


try:
    asyncio.run(main())
finally:
    srv.terminate()
    srv.wait(timeout=5)
