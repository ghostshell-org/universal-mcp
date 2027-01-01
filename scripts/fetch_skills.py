#!/usr/bin/env python3
"""fetch_skills.py — download the LATEST REA skills from GitHub
(github.com/morluto/rea, .agents/skills/*) and install them into a client's
skills directory. Windows-first, idempotent, no git required (codeload tarball).

Usage:
    python scripts/fetch_skills.py                          # REA core skill -> opencode dir
    python scripts/fetch_skills.py --all                    # all 7 REA skills
    python scripts/fetch_skills.py --dest C:/Users/me/.claude/skills
    python scripts/fetch_skills.py --list
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import tarfile
import tempfile
import urllib.request
from pathlib import Path

REA_REPO = "morluto/rea"
REA_BRANCH = "main"
TARBALL = f"https://codeload.github.com/{REA_REPO}/tar.gz/refs/heads/{REA_BRANCH}"
# codeload tarballs extract under "<repo>-<branch>/", no owner prefix
SKILLS_PREFIX = f"rea-{REA_BRANCH}/.agents/skills/"

CORE_SKILL = "reverse-engineer-anything"

DEFAULT_DEST = (Path.home() / ".config" / "opencode" / "skills")


def _list_remote() -> list[str]:
    req = urllib.request.Request(
        f"https://api.github.com/repos/{REA_REPO}/contents/.agents/skills?ref={REA_BRANCH}",
        headers={"User-Agent": "universal-re-mcp-fetch", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return [e["name"] for e in json.loads(r.read().decode()) if e["type"] == "dir"]


def _download_and_install(names: list[str], dest: Path) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    results = {}
    req = urllib.request.Request(TARBALL, headers={"User-Agent": "universal-re-mcp-fetch"})
    with urllib.request.urlopen(req, timeout=180) as r:
        blob = r.read()
    with tempfile.TemporaryDirectory() as td:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
            wanted = {f"{SKILLS_PREFIX}{n}" for n in names}
            members = [m for m in tf.getmembers()
                       if any(m.name == w or m.name.startswith(w + "/") for w in wanted)]
            if not members:
                raise RuntimeError(
                    f"no skills found in {REA_REPO}@{REA_BRANCH} (looked for {sorted(wanted)})")
            tf.extractall(td, members=members, filter="data")
        for n in names:
            src = Path(td) / SKILLS_PREFIX / n
            if not src.exists():
                results[n] = {"status": "missing-in-repo"}
                continue
            target = dest / n
            if target.exists():
                shutil.rmtree(target, ignore_errors=True)  # refresh to latest
            shutil.copytree(src, target)
            results[n] = {"status": "installed", "path": str(target)}
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="install every REA skill, not just the core one")
    ap.add_argument("--only", default=None, help="comma list of specific skill names")
    ap.add_argument("--dest", default=str(DEFAULT_DEST),
                    help=f"skills destination (default: {DEFAULT_DEST})")
    ap.add_argument("--list", action="store_true", help="list remote skills and exit")
    args = ap.parse_args()

    if args.list:
        for n in sorted(_list_remote()):
            print(n)
        return 0

    try:
        available = _list_remote()
    except Exception as exc:
        print(f"ERROR: cannot reach {REA_REPO} on GitHub: {exc}")
        return 2

    if args.only:
        names = [x.strip() for x in args.only.split(",") if x.strip()]
    elif args.all:
        names = available
    else:
        names = [CORE_SKILL]

    bad = [n for n in names if n not in available]
    if bad:
        print(f"ERROR: not in {REA_REPO}/.agents/skills: {', '.join(bad)}")
        print(f"available: {', '.join(sorted(available))}")
        return 2

    print(f"downloading {len(names)} skill(s) from {REA_REPO}@{REA_BRANCH} (latest)...")
    try:
        results = _download_and_install(names, Path(args.dest))
    except Exception as exc:
        print(f"ERROR: {exc}")
        return 1
    for n, r in results.items():
        print(f"[{n}] {r['status']}: {r.get('path', '')}")
    ok = sum(1 for r in results.values() if r["status"] == "installed")
    print(f"\n{ok}/{len(names)} installed into {args.dest}")
    print("restart the IDE/agent so it picks up the new skills")
    return 0 if ok == len(names) else 1


if __name__ == "__main__":
    import sys
    sys.exit(main())
