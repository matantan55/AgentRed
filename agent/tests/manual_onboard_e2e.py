"""Manual e2e #2: the FULL connect-time loop over the mock transport.

onboard(host) -> ssh connect -> upload -> exec /recon -> JSON facts ->
matrix (ms_settings 95 verdict) -> exec /install vector=ms_settings ->
exit 0. Proves recon-at-connect drives the installer end to end, offline.

Run:  .venv/bin/python agent/tests/manual_onboard_e2e.py
"""
import os
import subprocess
import sys
import time

ROOT = "/Users/matanmishali/AntiGravity/AgentRed"
sys.path.insert(0, os.path.join(ROOT, "agent"))

mock = subprocess.Popen([".venv/bin/python", "agent/tests/mock_c2_server.py"],
                        cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(1.2)
    import agent_tools as at
    at.connect("127.0.0.1", 4444, "labtoken")
    r = at.run_tool("target_onboard",
                    {"host": "192.168.1.24", "username": "lab",
                     "password": "lab-only", "vector": "auto"}, confirm=True)
    st = r.get("steps", {})
    mx = st.get("matrix", {})
    inst = st.get("install", {})
    print("STATUS:", r.get("status"), "| stage:", r.get("stage", "-"))
    print("MATRIX:", mx.get("regime"), "->", mx.get("verdict"),
          "| options:", mx.get("options"))
    print("INSTALL:", inst.get("vector"), "exit", inst.get("exit_code"),
          "|", inst.get("stdout", "")[:70])
    ok = (r.get("status") == "ok" and mx.get("verdict") == "ms_settings"
          and inst.get("exit_code") == 0 and inst.get("vector") == "ms_settings")
    print("ONBOARD_E2E:", "PASS" if ok else "FAIL")
finally:
    mock.terminate()
    mock.wait(timeout=5)
