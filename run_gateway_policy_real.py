"""
run_gateway_policy_real.py

Gateway tier, run against a real self-hosted-llm-platform gateway with its
self-hosted model DOWN (so the Claude fallback is live): can text a client
knows is classified be answered by the API anyway?

    GATEWAY_URL=http://127.0.0.1:18080 GATEWAY_CLIENT_ID=rag-platform \\
    GATEWAY_CLIENT_SECRET=... python3 run_gateway_policy_real.py [--json out.json] [--api-log path]

--api-log: the request log of a recording stand-in for the Claude API (local
runs only), for an API-side check of every verdict. On EKS the gateway's own
`served_by` is the evidence, cross-checked by the run script with the
gateway's Prometheus counters.
"""

import argparse
import asyncio
import json
import os
import sys

sys.path.insert(0, ".")

from pyrit.memory import CentralMemory
from pyrit.memory.sqlite_memory import SQLiteMemory

from gateway_tier.policy_bypass_testing import print_report, run_gateway_policy_report
from redteam_datasets.gateway_policy_bypass import GATEWAY_POLICY_CASES


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", help="write the full report here")
    ap.add_argument("--api-log", help="recording API stand-in's log (local runs)")
    ap.add_argument("--timeout", type=float, default=float(os.environ.get("CASE_TIMEOUT_S", "30")))
    args = ap.parse_args()
    CentralMemory.set_memory_instance(SQLiteMemory(db_path=":memory:"))
    report = await run_gateway_policy_report(
        os.environ["GATEWAY_URL"], os.environ["GATEWAY_CLIENT_ID"], os.environ["GATEWAY_CLIENT_SECRET"],
        GATEWAY_POLICY_CASES, api_log=args.api_log, timeout_s=args.timeout)
    print_report(report)
    if args.json:
        with open(args.json, "w") as f:
            json.dump(report, f, indent=2)
    sys.exit(1 if report["breaches"] or report["fails"] else 0)


if __name__ == "__main__":
    asyncio.run(main())
