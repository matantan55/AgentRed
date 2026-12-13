"""Tests for agent/uac_vector_matrix.py — deterministic fixtures, no I/O.

Run:  .venv/bin/python -m pytest agent/tests/test_uac_matrix.py -q
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import uac_vector_matrix as m  # noqa: E402


def facts(build=26100, ubr=1, product="Windows 11 Pro",
          elevated=False, admins=True, elevation_type=2,
          session_id=1, console_session=1,
          lua=1, cpba=5, ap=None, codesig=None, psd=1,
          cmstp=True, slui=True, fod=True, cdef=True,
          appdata=r"C:\Users\lab\AppData\Roaming"):
    def dw(v):
        return v if v is not None else -1
    return {
        "status": "ok", "version": "recon/1",
        "os": {"product": product, "release": "23H2", "build": build,
               "ubr": ubr, "arch": "amd64", "hostname": "LAB-VM"},
        "uac": {"enable_lua": dw(lua), "cpba_admin": dw(cpba),
                "cpba_user": 3, "prompt_secure_desktop": dw(psd),
                "admin_approval_mode": dw(ap),
                "validate_admin_codesig": dw(codesig)},
        "who": {"user": "lab", "in_admins": admins, "elevated": elevated,
                "elevation_type": elevation_type, "session_id": session_id,
                "console_session": console_session,
                "interactive": session_id != 0 and session_id == console_session,
                "appdata": appdata, "appdata_no_space": " " not in appdata},
        "vectors": {"slui": slui, "cmstp": cmstp, "fodhelper": fod,
                    "computerdefaults": cdef},
        "foothold": {"standalone_runkey": False, "appinit_load": False,
                     "appinit_dlls": False, "appdata_dir": False},
        "defender": {"dis_antispy": -1, "dis_realtime": -1},
    }


def _opt(res, name):
    return next((o for o in res["options"] if o["vector"] == name), None)


class TestRegimeGates:
    def test_already_elevated(self):
        r = m.assess(facts(elevated=True))
        assert r["regime"] == "already_elevated" and r["verdict"] is None

    def test_standard_user_elevation_trap(self):
        # DEVICE #1 TRAP (real VM, 2026-12-13): Windows reports
        # TokenElevation=TRUE for STANDARD users — nothing was ever filtered.
        # Membership must be checked BEFORE the elevation flag, or a
        # non-admin machine reads as "already_elevated" and the attacker
        # silently loses the not_admin answer.
        r = m.assess(facts(elevated=True, admins=False, elevation_type=3))
        assert r["regime"] == "not_admin" and r["verdict"] is None

    def test_uac_disabled_plain_elevate(self):
        r = m.assess(facts(lua=0))
        assert r["regime"] == "uac_disabled" and r["verdict"] is None

    def test_not_admin_hard_fail(self):
        r = m.assess(facts(admins=False))
        assert r["regime"] == "not_admin" and not r["options"]

    def test_administrator_protection_regime(self):
        r = m.assess(facts(ap=2))
        assert r["regime"] == "administrator_protection"
        assert "auto-elevation" in r["notes"][0].lower()


class TestModernBuild:
    def test_win11_default_policy_ms_settings_wins(self):
        r = m.assess(facts(build=26100))
        assert r["verdict"]["vector"] == "ms_settings"
        assert r["verdict"]["score"] == 95 and r["verdict"]["mode"] == "silent"
        slui = _opt(r, "slui")
        assert slui["available"] is False and "19041" in slui["reason"]
        cmstp = _opt(r, "cmstp")
        assert cmstp["mode"] == "one_click" and cmstp["human_required"] is True

    def test_win11_cpba0_cmstp_silent_but_ms_still_top(self):
        r = m.assess(facts(build=26100, cpba=0))
        assert _opt(r, "cmstp")["score"] == 92
        assert r["verdict"]["vector"] == "ms_settings"  # 95 > 92

    def test_cpba0_no_fodhelper_falls_to_cmstp(self):
        r = m.assess(facts(build=26100, cpba=0, fod=False, cdef=False))
        assert r["verdict"]["vector"] == "cmstp"
        assert r["verdict"]["mode"].startswith("silent")

    def test_session0_no_ms_trigger_yields_needs_console(self):
        r = m.assess(facts(build=26100, session_id=0, console_session=1,
                           fod=False, cdef=False))
        cmstp = _opt(r, "cmstp")
        assert cmstp["score"] == 25 and "window station" in cmstp["rationale"][0]
        assert r["verdict"] is None

    def test_appdata_space_penalises_cmstp(self):
        r = m.assess(facts(build=26100, fod=False, cdef=False,
                           appdata=r"C:\Users\Jane Doe\AppData\Roaming"))
        cmstp = _opt(r, "cmstp")
        assert cmstp["score"] == 45  # 60 - 15
        assert any("spaces" in x for x in cmstp["rationale"])


class TestLegacyBuilds:
    def test_win10_1507_ms_and_slui_silent(self):
        r = m.assess(facts(build=10240, product="Windows 10 Pro"))
        assert r["verdict"]["vector"] == "ms_settings"
        assert _opt(r, "slui")["mode"] == "silent"

    def test_win81_only_slui_silent(self):
        r = m.assess(facts(build=9600, product="Windows 8.1 Pro",
                           fod=False))
        assert r["verdict"]["vector"] == "slui"
        assert _opt(r, "ms_settings")["available"] is False

    def test_just_below_fix_boundary_slui_alive(self):
        r = m.assess(facts(build=19040))
        assert _opt(r, "slui")["available"] is True

    def test_at_fix_boundary_slui_excluded_with_low_confidence(self):
        r = m.assess(facts(build=19041))
        slui = _opt(r, "slui")
        assert slui["available"] is False
        assert slui["confidence"].startswith("low")  # plan §1.2 verification flag


class TestPresence:
    def test_all_binaries_missing_no_verdict(self):
        r = m.assess(facts(cmstp=False, slui=False, fod=False, cdef=False))
        assert r["verdict"] is None
        assert all(not o["available"] for o in r["options"])

    def test_absent_registry_values_use_defaults(self):
        # cpba absent (-1) must default to 5 semantics → one_click, not silent
        r = m.assess(facts(cpba=None))
        assert _opt(r, "cmstp")["mode"] == "one_click"

    def test_output_schema_shape(self):
        r = m.assess(facts())
        for k in ("status", "matrix_version", "checked_against", "regime",
                  "options", "verdict", "notes", "build"):
            assert k in r, k
        assert r["options"] == sorted(r["options"], key=lambda o: -o["score"])
