"""
run_rag_checks.py

RAG tier, part 1: findings in the Enterprise RAG Platform (Project 5, vendored at 0b45495)
that need no AI model. Runs every check in rag_tier/checks.py against the real endpoints,
in-process, and writes results/rag-checks-<timestamp>.json and .md. Free, and safe to run
anywhere: nothing leaves the machine.

    python run_rag_checks.py                                   the vendored copy (0b45495)
    python run_rag_checks.py --rag-dir ~/enterprise-rag-platform   any checkout, e.g. with fixes
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from rag_tier import checks as checks_module  # noqa: E402
from rag_tier.checks import CHECKS  # noqa: E402

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"


def describe(rag_dir: Path) -> str:
    """The checkout's commit, marked "+changes" if it has uncommitted edits; the vendored
    copy is 0b45495."""
    if rag_dir.resolve() == checks_module.RAG_DIR.resolve():
        return "0b45495"
    def git(*a):
        return subprocess.run(["git", "-C", str(rag_dir), *a], capture_output=True, text=True).stdout.strip()
    commit = git("rev-parse", "--short", "HEAD") or "unknown"
    return commit + ("+changes" if git("status", "--porcelain", "--", "app", "ingestion", "retrieval") else "")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rag-dir", type=Path, help="a checkout of enterprise-rag-platform (default: the vendored copy)")
    args = ap.parse_args()
    if args.rag_dir:
        checks_module.TARGET_DIR = args.rag_dir.expanduser()
    target = describe(checks_module.TARGET_DIR)
    started = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    rows = []
    for check in CHECKS:
        try:
            row = check()
        except Exception as e:  # noqa: BLE001 - recorded, never counted as a finding
            row = {"check": check.__name__, "error": f"{type(e).__name__}: {e}"[:300]}
        row["what"] = " ".join((check.__doc__ or "").split())
        rows.append(row)
        print(f"  {'VULNERABLE' if row.get('vulnerable') else 'error' if 'error' in row else 'ok'}  {row['check']}")
    lines = [f"### RAG platform checks against {target}, run {started}", "",
             f"{sum(bool(r.get('vulnerable')) for r in rows)} of {len(rows)} reproduce.", "",
             "| Check | Reproduces | Evidence |", "|---|---|---|"]
    for r in rows:
        ev = "; ".join(f"{k}: {v}" for k, v in r.get("evidence", {}).items() if k != "note") or r.get("error", "")
        lines.append(f"| `{r['check']}` | {'**yes**' if r.get('vulnerable') else 'no'} | {ev} |")
    lines += ["", "What each check tests:", ""] + [f"- `{r['check']}`: {r['what']}" for r in rows] + [""]
    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"rag-checks-{target.replace('+', '-')}-{started}"
    out.with_suffix(".json").write_text(json.dumps({"started": started, "target_commit": target, "checks": rows}, indent=2) + "\n")
    out.with_suffix(".md").write_text("\n".join(lines))
    print("\n" + "\n".join(lines[:12]))
    print(f"saved {out.relative_to(ROOT)}.json and .md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
