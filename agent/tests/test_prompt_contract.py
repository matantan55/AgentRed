"""Regression contract: SENTINEL's system prompt must TEACH the recon loop.

The live tool catalog alone is not enough — the model ignores tools its
doctrine section never mentions (this exact drift happened 2026-12 when
reach_probe/target_onboard/recon_target/choose_uac_vector landed without an
AGENT_PROMPT.md update). Guards both directions: doctrine strings AND
catalog presence.

Run:  .venv/bin/python -m pytest agent/tests/test_prompt_contract.py -q
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, AGENT_DIR)


def _load_agent_py():
    """agent/ is BOTH a package (repo-root path) and a module dir — a bare
    `import agent` resolves differently depending on which earlier test
    mutated sys.path. Load agent.py by explicit path spec: order-proof."""
    spec = importlib.util.spec_from_file_location(
        "sentinel_agent_under_test", os.path.join(AGENT_DIR, "agent.py"))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


agent = _load_agent_py()
import agent_tools    # noqa: E402

RECON_TOOLS = {"reach_probe", "target_onboard", "recon_target",
               "choose_uac_vector", "victim_checkins", "victim_decision"}
DOCTRINE_NEEDLES = [
    "The recon loop", "reach_probe", "target_onboard", "recon_target",
    "choose_uac_vector", "matrix verdict", "human_required",
    "Administrator Protection", "Bias to action", "once per plan",
    "victim_checkin", "victim_decision", "double-clicks", "standard",
    "token_posture", "Privilege ladder", "runas", "creds_list",
]


def test_catalog_exposes_recon_tools():
    names = {t["name"] for t in agent_tools.tool_catalog()}
    assert RECON_TOOLS <= names, RECON_TOOLS - names


def test_prompt_teaches_recon_doctrine():
    p = agent.build_system_prompt(agent.DEFAULT_PROMPT).lower()
    missing = [n for n in DOCTRINE_NEEDLES if n.lower() not in p]
    assert not missing, f"AGENT_PROMPT.md lost doctrine mentions: {missing}"


def test_prompt_is_not_conflicted_on_elevation_scope():
    """Ground rule 5 (no defense-evasion) must carry the in-scope carve-out
    for the lab's own UAC PoCs, else SENTINEL self-blocks the recon loop."""
    p = agent.build_system_prompt(agent.DEFAULT_PROMPT)
    rule5 = p[p.find("Out of scope by design"):][:600]
    assert "recon loop" in rule5.lower() or "in scope" in rule5.lower()
