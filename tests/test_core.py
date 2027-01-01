"""Unit + integration tests (platform-skipped where tooling is absent)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

FIX = ROOT / "fixtures" / "crackme_win64.exe"
UPX_FIX = ROOT / "fixtures" / "crackme_upx.exe"


# ---------------------------------------------------------------- unit
def test_mi_parser_nested():
    from universal_re_mcp.dal.gdb_mi import parse_mi_line
    rec = parse_mi_line('12^done,stack=[frame={level="0",addr="0x1400"},frame={level="1"}]')
    assert rec["token"] == "12" and rec["cls"] == "done"
    stack = rec["payload"]["stack"]
    assert stack[0]["frame"]["level"] == "0" and stack[1]["frame"]["level"] == "1"


def test_mi_parser_console_stream():
    from universal_re_mcp.dal.gdb_mi import parse_mi_line
    rec = parse_mi_line('~"Thread 1 hit Breakpoint 1\\n"')
    assert rec["kind"] == "~" and "Breakpoint" in rec["raw"]


def test_mi_parser_never_stalls():
    from universal_re_mcp.dal.gdb_mi import parse_mi_line
    rec = parse_mi_line('*stopped,frame={addr="0x1"},thread-id="1"')
    assert rec["payload"]["frame"]["addr"] == "0x1"


def test_detect_protector_upx():
    if not UPX_FIX.exists():
        pytest.skip("upx fixture missing")
    from universal_re_mcp.tools.anti_tools import detect_protector
    det = detect_protector(str(UPX_FIX))
    assert det["protector"] == "upx" and det["confidence"] == "high"


def test_detect_protector_clean():
    from universal_re_mcp.tools.anti_tools import detect_protector
    det = detect_protector(str(FIX))
    assert det["protector"] is None


def test_capabilities_matrix():
    from universal_re_mcp.dal.capabilities import get_matrix
    m = get_matrix({"gdb": {"available": True}})
    assert m["gdb"]["available"] and m["frida"]["tracing"] is True


def test_sniff_and_pick():
    from universal_re_mcp.eal.selector import pick
    res = pick(str(FIX), {"ida": {"available": True, "rank": 1}})
    assert res["recommended"] == "ida" and res["file"]["kind"] == "pe"


def test_errors_shape():
    from universal_re_mcp.errors import fail
    d = fail("X", "m", "fix", True)
    assert d["error"]["code"] == "X" and d["error"]["suggested_fix"] == "fix"


# ---------------------------------------------------------------- integration
def _ida_available():
    try:
        import idapro  # noqa: F401
        return FIX.exists()
    except Exception:
        return False


@pytest.mark.skipif(not _ida_available(), reason="idalib not available")
def test_ida_engine_roundtrip():
    from universal_re_mcp.eal.ida_engine import IdaEngine
    e = IdaEngine(str(FIX), artifacts_dir=ROOT / ".universal-re-mcp" / "artifacts")
    try:
        assert e.info().functions and e.info().functions > 10
        dec = e.decompile("check_pw")
        assert "strcmp" in dec["pseudocode"]
        assert e.strings(filter="flag")["strings"]
    finally:
        e.close()


def test_r2_engine_roundtrip():
    from universal_re_mcp.config import detect_paths
    if not detect_paths().r2_bin:
        pytest.skip("radare2 missing")
    from universal_re_mcp.eal.r2_engine import R2Engine
    e = R2Engine(str(FIX), artifacts_dir=ROOT / ".universal-re-mcp" / "artifacts")
    try:
        fns = e.functions(filter="check")
        assert any("check_pw" in f["name"] for f in fns["functions"])
    finally:
        e.close()


@pytest.mark.skipif(not Path(r"D:\Tools\mingw64\bin\gdb.exe").exists(),
                    reason="gdb missing")
def test_gdb_backend_flow():
    from universal_re_mcp.dal.gdb_mi import GdbMiBackend
    be = GdbMiBackend(ROOT / ".universal-re-mcp" / "artifacts", r"D:\Tools\mingw64\bin\gdb.exe")
    try:
        be.start(str(ROOT / "fixtures" / "crackme_auto.exe"))
        be.bp_add("check_pw")
        be.continue_()
        ev = None
        for _ in range(12):
            ev = be.wait_event(5, kinds=["breakpoint-hit", "exit", "signal"])
            if ev is None or ev.symbol == "check_pw" or ev.kind != "breakpoint-hit":
                break
        assert ev is not None and ev.symbol == "check_pw"
        regs = be.reg_read(["rip", "rcx"])
        assert regs["registers"]["rip"].startswith("0x")
    finally:
        be.kill()
        be.close()


def test_anti_scan_static():
    if not UPX_FIX.exists():
        pytest.skip("upx fixture missing")
    from universal_re_mcp.tools.anti_tools import ANTI_DEBUG_IMPORTS, detect_protector
    assert "isdebuggerpresent" in ANTI_DEBUG_IMPORTS
    assert detect_protector(str(UPX_FIX))["protector"] == "upx"
