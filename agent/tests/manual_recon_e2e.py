"""P1/P2 end-to-end proof: mock C2 serves recon facts -> agent_tools relay
-> uac_vector_matrix -> ranked verdict. Manual (not pytest — needs a socket).

Run:  .venv/bin/python agent/tests/manual_recon_e2e.py
"""
import os
import subprocess
import sys
import time

ROOT = "/Users/matanmishali/AntiGravity/AgentRed"
sys.path.insert(0, os.path.join(ROOT, "agent"))

mock = subprocess.Popen(
    [".venv/bin/python", "agent/tests/mock_c2_server.py"],
    cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(1.2)
    import agent_tools as at
    at.connect("127.0.0.1", 4444, "labtoken")
    r = at.run_tool("recon_target")
    print("RECON_TOOL:", r.get("status"), "| keys:",
          sorted(k for k in r if k != "status"))
    t = at.run_tool("choose_uac_vector", {"refresh": False})
    v = t.get("verdict") or {}
    print("MATRIX:", t.get("status"), "| regime:", t.get("regime"),
          "| verdict:", v.get("vector"), v.get("score"), v.get("mode"))
    print("OPTIONS:", [(o["vector"], o["score"], o["available"])
                       for o in t.get("options", [])])
    ok = (t.get("status") == "ok" and v.get("vector") == "ms_settings"
          and v.get("score") == 95)
    print("E2E_RESULT:", "PASS" if ok else "FAIL")
finally:
    mock.terminate()
    mock.wait(timeout=5)
