"""Deterministic eval runner (R37): executes scenario YAMLs as scripted
tool-call sequences and checks expectations. Reports success rate + token cost
(approximated by response JSON size). An LLM agent can run the same YAMLs; the
rubric doubles as its instruction sheet.

Usage:  python evals/run_evals.py [scenario.yaml ...]
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path

import yaml
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
FIXTURES = ROOT / "fixtures"


def server_args(scenario: dict) -> list[str]:
    exts = scenario.get("extensions", "static,triage,dbg")
    return ["-m", "universal_re_mcp.server", "--ext", exts] + \
           (["--unsafe"] if scenario.get("unsafe") else [])


async def run_scenario(path: Path) -> dict:
    sc = yaml.safe_load(path.read_text(encoding="utf-8"))
    name = sc.get("name", path.stem)
    calls = sc.get("calls", [])
    expect = sc.get("expect", {})
    tokens = 0
    results = []
    sid = None
    params = StdioServerParameters(
        command=PY, args=server_args(sc),
        env={**os.environ, "PYTHONPATH": str(ROOT / "src"),
             "GHIDRA_INSTALL_DIR": os.environ.get("GHIDRA_INSTALL_DIR", ""),
             "JAVA_HOME": os.environ.get("JAVA_HOME", "")})
    t0 = time.time()
    try:
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                for call in calls:
                    tool = call["tool"]
                    args = dict(call.get("args", {}))
                    for k, v in args.items():
                        if isinstance(v, str):
                            args[k] = v.replace("${FIXTURES}", str(FIXTURES))
                            if sid:
                                args[k] = args[k].replace("${SID}", sid)
                    res = await s.call_tool(tool, args)
                    text = res.content[0].text if res.content else "{}"
                    tokens += len(text) // 4  # rough token estimate
                    data = json.loads(text)
                    if tool in ("db_open", "dbg_start", "frida_spawn", "unpack_run") and data.get("session_id"):
                        sid = data["session_id"]
                    ok = data.get("ok", False)
                    results.append({"tool": tool, "ok": ok})
                    if "stops_at" in sc and not ok:
                        break
    except Exception as exc:
        return {"name": name, "pass": False, "error": str(exc)[:300],
                "steps": results, "tokens": tokens}
    # expectations
    passed = True
    checks = []
    min_ok = expect.get("min_tools_ok", len(calls))
    n_ok = sum(1 for r in results if r["ok"])
    checks.append({"check": "tools_ok", "want": min_ok, "got": n_ok})
    passed &= n_ok >= min_ok
    for must in expect.get("must_contain", []):
        # must_contain: substring must appear in any step's tool name
        hit = any(must in r["tool"] for r in results)
        checks.append({"check": f"called:{must}", "got": hit})
        passed &= hit
    return {"name": name, "pass": passed, "checks": checks, "steps": results,
            "tokens": tokens, "seconds": round(time.time() - t0, 1)}


async def main(files: list[str]) -> None:
    scenarios = [Path(f) for f in files] or sorted((ROOT / "evals").glob("*.yaml"))
    report = []
    for p in scenarios:
        r = await run_scenario(p)
        report.append(r)
        print(f"{'PASS' if r['pass'] else 'FAIL'}  {r['name']:38s} "
              f"steps={len(r['steps']):2d} tokens~{r['tokens']:5d} {r.get('seconds','')}s"
              + (f" err={r['error']}" if r.get("error") else ""))
    total = len(report)
    good = sum(1 for r in report if r["pass"])
    toks = sum(r["tokens"] for r in report)
    print(f"\n{'='*60}\n{good}/{total} scenarios passed ({100*good/max(total,1):.0f}%), "
          f"~{toks} tokens total (mean {toks//max(total,1)}/scenario)")
    (ROOT / "evals" / "report.json").write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
