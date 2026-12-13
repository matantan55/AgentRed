"""UAC vector decision matrix — pure, local, unit-testable, DATA-driven.

Consumes the facts JSON produced by the on-target `recon` module
(dll.cpp recon_mod) and ranks the lab's escalation vectors:

    ms_settings  HKCU ms-settings ProgID hijack + fodhelper/computerdefaults
                 (reference impl: files/red-ms-settings.cpp)
    slui         HKCU exefile hijack + slui.exe runas   (reference: red.cpp)
    cmstp        INF RunPreSetupCommands via CMLuaUtil (reference: standalone.cpp)

Design rule: verdicts live HERE, not in the implant — technique lifetimes
change faster than we redeploy binaries. Update the DATA block, rerun
pytest, done. Never edit the matrix from target-side code paths.

Authorized lab use only.
"""
from __future__ import annotations

MATRIX_VERSION = "1.0"
CHECKED_AGAINST = "UACMe 3.7.1 (Jul 2026), PZ Administrator-Protection (Jan 2026), lab docs (Dec 2026)"

# ── DATA: public-status table. `fixed_in_build` = first build where the
# vector is believed DEAD per source; `confidence` flags disputed entries.
VECTORS = {
    "ms_settings": {
        "label": "ms-settings ProgID hijack + fodhelper.exe (UACMe #33/#70)",
        "min_build": 10240,            # Win10 TH1+
        "fixed_in_build": None,        # "unfixed" in UACMe 3.7.1
        "requires_binaries": ("fodhelper", "computerdefaults"),
        "any_of": True,
        "silent": True, "needs_console": False,
        "confidence": "high",
        "source": "UACMe 3.7.1: unfixed; empirical: works 24H2 + Canary (issue #158)",
    },
    "slui": {
        "label": "HKCU exefile hijack + slui.exe (UACMe #45 family)",
        "min_build": 9600,             # Win8.1+
        "fixed_in_build": 19041,       # disputed: current README vs old forks
        "requires_binaries": ("slui",), "any_of": False,
        "silent": True, "needs_console": False,
        "confidence": "low — fixed-in-19041 claim conflicts with fork data; VERIFY on lab VM (plan §1.2, P5)",
        "source": "UACMe README #45; red.cpp implements this family",
    },
    "cmstp": {
        "label": "cmstp.exe INF RunPreSetupCommands via CMLuaUtil (UACMe #41 adjacent; T1218.003)",
        "min_build": 7600,
        "fixed_in_build": None,
        "requires_binaries": ("cmstp",), "any_of": False,
        "silent": "policy-dependent",  # silent iff CPBA==0, else one secure-desktop click
        "needs_console": "policy-dependent",
        "confidence": "high",
        "source": "oddvar/subTee; files/cmstp_bypass_report.md; standalone.cpp",
    },
}

# Registry-absent defaults (recon reports -1 for absent values).
_ABSENT_DEFAULTS = {"enable_lua": 1, "cpba_admin": 5, "admin_approval_mode": 1}


def _n(v, default=None):
    """facts numbers arrive as floats; -1/None/0-as-absent handled by callers."""
    if v is None:
        return default
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _policy(uac: dict, key: str) -> int:
    raw = _n(uac.get(key), -1)
    return _ABSENT_DEFAULTS[key] if raw == -1 else raw


def assess(facts: dict) -> dict:
    """facts = recon 'collect' response. Returns regime, ranked options,
    top verdict (None when no vector scores >= 60) and hard-fail reasons."""
    os_   = facts.get("os", {}) or {}
    uac   = facts.get("uac", {}) or {}
    who   = facts.get("who", {}) or {}
    vec   = facts.get("vectors", {}) or {}

    build    = _n(os_.get("build"), 0)
    elevated = bool(who.get("elevated"))
    admins   = bool(who.get("in_admins"))
    enable_lua = _policy(uac, "enable_lua")
    cpba       = _policy(uac, "cpba_admin")
    ap_mode    = _policy(uac, "admin_approval_mode")
    interactive = bool(who.get("interactive"))
    appdata_ok  = bool(who.get("appdata_no_space", True))

    out = {"status": "ok", "matrix_version": MATRIX_VERSION,
           "checked_against": CHECKED_AGAINST, "build": build,
           "regime": "legacy_uac", "options": [], "verdict": None, "notes": []}

    # ── regime gates: order = plan §3 (0..3), corrected by device #1 ───
    # MEMBERSHIP FIRST: Windows reports TokenElevation=TRUE for STANDARD
    # users too (their token was never filtered — there was nothing to
    # filter). Live VM check-in 2026-12-13 proved `elevated` alone is a lie
    # for non-admins; a standard user has no admin rights to bypass INTO.
    if not admins:
        out["regime"] = "not_admin"
        out["notes"].append("User is NOT in local Administrators: all three vectors hard-fail. "
                            "UAC bypass elevates EXISTING admin rights — it cannot create them. "
                            "Decision plane: deliver a foothold anyway with vector=standard "
                            "(agent + persistence at user rights; elevation is a separate phase).")
        return out
    etype = _n(who.get("elevation_type"), 0)      # 1=Full 2=Limited 3=Default
    if elevated or etype == 1:
        out["regime"] = "already_elevated"
        out["notes"].append("Admin token is already High/System — no UAC vector needed; "
                            "spawn /agent directly.")
        return out
    if enable_lua == 0:
        out["regime"] = "uac_disabled"
        out["notes"].append("EnableLUA=0: an admin-group token can simply request High IL "
                            "(no auto-elevation trick required).")
        return out
    if ap_mode == 2:
        out["regime"] = "administrator_protection"
        out["notes"].append("TypeOfAdminApprovalMode=2 — Administrator Protection regime "
                            "(Win11 24H2/25H2/26H2): auto-elevation REMOVED, every request is a "
                            "credential prompt. ALL auto-elevation vectors dead. KB5120998 ships "
                            "it; Oct-2026 security baselines turn it ON.")
        return out

    # ── per-vector availability + scoring ──────────────────────────────
    for name, v in VECTORS.items():
        reasons = []
        present = any(vec.get(b) for b in v["requires_binaries"]) if v["any_of"] \
            else all(vec.get(b) for b in v["requires_binaries"])
        if not present:
            out["options"].append({"vector": name, "available": False, "score": 0,
                                   "mode": "n/a", "human_required": False,
                                   "reason": f"binary absent on target: {v['requires_binaries']}",
                                   "confidence": v["confidence"], "source": v["source"]})
            continue
        if v["min_build"] and build < v["min_build"]:
            out["options"].append({"vector": name, "available": False, "score": 0,
                                   "mode": "n/a", "human_required": False,
                                   "reason": f"build {build} < first-supported {v['min_build']}",
                                   "confidence": v["confidence"], "source": v["source"]})
            continue
        if v["fixed_in_build"] and build >= v["fixed_in_build"]:
            out["options"].append({"vector": name, "available": False, "score": 0,
                                   "mode": "n/a", "human_required": False,
                                   "reason": f"believed fixed from build {v['fixed_in_build']} "
                                             f"(this target: {build})",
                                   "confidence": v["confidence"], "source": v["source"]})
            continue

        score, mode, human = 95, "silent", False
        if name == "slui":
            score = 90
        if name == "cmstp":
            if cpba == 0:
                score, mode, human = 92, "silent (CPBA=0: no prompt)", False
                reasons.append("ConsentPromptBehaviorAdmin=0 elevates without prompting — "
                               "cmstp becomes the silent modern-build choice.")
            elif interactive:
                score, mode, human = 60, "one_click", True
                reasons.append("One UAC consent click required on the SECURE DESKTOP "
                               "(consent.exe — cannot be automated from medium IL). "
                               "Human must be physically at the console.")
            else:
                score, mode, human = 25, "needs_console", True
                reasons.append("No console session for this user: the consent dialog has no "
                               "window station to appear on — attempt will hang/fail. "
                               "(Plan §8: consent dialog ≠ our advpack dialog.)")
            if not appdata_ok:
                score -= 15
                reasons.append("APPDATA contains spaces — INF payload line quoting caveat "
                               "(standalone.cpp §16); use a path without spaces.")
        if v["confidence"].startswith("low"):
            reasons.append(v["confidence"])

        out["options"].append({
            "vector": name, "available": True, "score": score, "mode": mode,
            "human_required": human, "label": v["label"],
            "rationale": reasons, "confidence": v["confidence"], "source": v["source"],
        })

    avail = [o for o in out["options"] if o["available"]]
    out["options"] = sorted(out["options"], key=lambda o: -o["score"])
    if avail and avail[0]["score"] >= 60:
        out["verdict"] = avail[0]
        runner = [o for o in avail[1:] if o["score"] >= 60]
        if runner:
            out["notes"].append("alternatives: " + ", ".join(
                f"{o['vector']}({o['score']})" for o in runner))
    else:
        out["regime"] = out.get("regime", "no_viable_vector")
        out["notes"].append("No vector scored >=60. Read 'options' for per-vector "
                            "prerequisite failures; consider reporting to operator.")
    return out


if __name__ == "__main__":
    import json, sys
    data = json.load(sys.stdin) if not sys.stdin.isatty() else {}
    print(json.dumps(assess(data), indent=2))
