# AgentRed — Unified Build & Test Makefile
# Lab/course use only.
#
# Usage:
#   make dll            Build AppInit_DLLs.dll (requires ATTACKER_IP)
#   make loader         Build main.exe
#   make loadtest       Build loadtest.exe
#   make cmstp          Build cmstp_bypass.exe
#   make all-win        Build all Windows artifacts
#   make test           Run Python test suite (server modules + agent tools)
#   make mock           Start the mock C2 server on 127.0.0.1:4444
#   make server         Start the real C2 server (needs C2_AUTH_TOKEN)
#   make tui            Start the operator TUI (needs C2_AUTH_TOKEN + OPENROUTER_API_KEY)
#   make clean          Remove generated build artifacts

CXX      := x86_64-w64-mingw32-g++
CXXFLAGS := --static -mwindows -std=c++17 -O2
VENV     := .venv/bin/python

.PHONY: all-win dll loader loadtest cmstp test mock server tui clean help

help:
	@echo "Targets: dll  loader  loadtest  cmstp  all-win  test  mock  server  tui  clean"
	@echo ""
	@echo "  make dll ATTACKER_IP=\$$(ipconfig getifaddr en0)"
	@echo "  make test"
	@echo "  make mock   # then in another terminal: make tui"

# ── Windows cross-compile targets ────────────────────────────────────

dll:
ifndef ATTACKER_IP
	$(error Set ATTACKER_IP, e.g.: make dll ATTACKER_IP=$$(ipconfig getifaddr en0))
endif
	ATTACKER_IP=$(ATTACKER_IP) bash build_dll.sh

loader: main.exe
main.exe: red.cpp
	$(CXX) $(CXXFLAGS) -o main.exe red.cpp \
		-lwintrust -lshell32 -ladvapi32 -lpsapi

loadtest: loadtest.exe
loadtest.exe: loadtest.cpp
	$(CXX) $(CXXFLAGS) -o loadtest.exe loadtest.cpp

cmstp: cmstp_bypass.exe
cmstp_bypass.exe: files/cmstp_bypass.cpp
	$(CXX) $(CXXFLAGS) -o cmstp_bypass.exe files/cmstp_bypass.cpp -lshell32

all-win: loader loadtest cmstp
	@echo "--- loader + loadtest + cmstp built (DLL requires separate: make dll ATTACKER_IP=...) ---"

# ── Python targets ───────────────────────────────────────────────────

test:
	$(VENV) -m unittest agent/tests/test_agent_tools.py -v
	$(VENV) -m unittest agent/tests/test_server_modules.py -v

mock:
	$(VENV) agent/tests/mock_c2_server.py

server:
	cd c2_server && ../$(VENV) server.py

tui:
	$(VENV) agent/agent_tui.py

# ── Cleanup ──────────────────────────────────────────────────────────

clean:
	rm -f main.exe loadtest.exe cmstp_bypass.exe dll.gen.cpp
	rm -f AppInit_DLLs.dll
	@echo "cleaned build artifacts"
