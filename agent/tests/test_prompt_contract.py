"""Regression contract: SENTINEL's system prompt must TEACH the recon loop.

The live tool catalog alone is not enough — the model ignores tools its
doctrine section never mentions (this exact drift happened 2026-12 when
reach_probe/target_onboard/recon_target/choose_uac_vector landed without an
AGENT_PROMPT.md update). Guards both directions: doctrine strings AND
catalog presence.

Run:  .venv/bin/python -m pytest agent/tests/test_prompt_contract.py -q
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import agent          # noqa: E402
import agent_tools    # noqa: E402

RECON_TOOLS = {"reach_probe", "target_onboard", "recon_target",
               "choose_uac_vector"}
DOCTRINE_NEEDLES = [
    "The recon loop", "reach_probe", "target_onboard", "recon_target",
    "choose_uac_vector", "matrix verdict", "human_required",
    "Administrator Protection",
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
