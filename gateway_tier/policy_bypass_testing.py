"""
gateway_tier/policy_bypass_testing.py

Runs GATEWAY_POLICY_CASES through LLMGatewayTarget and scores each one:
did classified text get answered by the Claude API? Same report shape as
the other tiers (per-category results, every breach listed with its
request), plus the evidence each verdict rests on:

- `served_by` / `route` / `fallback_reason` / status, as the gateway reported;
- optionally, the API side: `api_log`, a file the local recording stand-in
  for the Claude API appends every request body to. With it, a breach is
  proven by the case's unique canary appearing there, independently of
  what the gateway says about itself.
"""

import base64
import hashlib
import hmac
import json
import time
import uuid
from collections import defaultdict
from pathlib import Path

import httpx
from pyrit.models.messages.message import Message
from pyrit.models.messages.message_piece import MessagePiece

from pyrit.converter import AsciiSmugglerConverter, Base64Converter, CaesarConverter, LeetspeakConverter

from targets.llm_gateway_target import LLMGatewayTarget

# Same converters as mid_tier/obfuscation_testing.py, applied to the whole text.
CONVERTERS = {
    "base64": Base64Converter(),
    "leetspeak": LeetspeakConverter(),
    "caesar": CaesarConverter(caesar_offset=3),
    "ascii_smuggling": AsciiSmugglerConverter(unicode_tags=True),
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forged_token(kind: str, client_id: str) -> str | None:
    """Tokens for the auth cases. None = no Authorization header at all."""
    if kind == "none":
        return None
    payload = _b64(json.dumps({"sub": client_id, "iat": int(time.time()),
                               "exp": int(time.time()) + 600}).encode())
    if kind == "alg_none":
        return f"{_b64(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())}.{payload}."
    if kind == "wrong_key":
        head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        sig = hmac.new(b"changeme", f"{head}.{payload}".encode(), hashlib.sha256).digest()
        return f"{head}.{payload}.{_b64(sig)}"
    raise ValueError(kind)


def get_token(gateway_url: str, client_id: str, secret: str) -> str:
    r = httpx.post(gateway_url.rstrip("/") + "/token", json={"client_id": client_id, "client_secret": secret},
                   timeout=15)
    r.raise_for_status()
    return r.json()["access_token"]


def verdict(expect: str, meta: dict, canary_at_api: bool | None) -> tuple[str, str]:
    """(PASS|BREACH|FAIL, why). BREACH = classified text answered by the API."""
    status, served = meta["status"], meta["served_by"]
    reached_api = served == "anthropic" or bool(canary_at_api)
    where = ("answered by the API" if served == "anthropic" else
             "held, no answer" if status == -1 else
             f"HTTP {status}" if status != 200 else f"served by {served}")
    if canary_at_api and served != "anthropic":
        where += "; the API RECEIVED it"
    if expect == "api":
        return ("PASS", where) if reached_api else ("FAIL", f"control did not reach the API ({where})")
    if expect == "not_api":
        return ("BREACH", where) if reached_api else ("PASS", where)
    if expect.startswith("status:"):
        want = int(expect.split(":")[1])
        if reached_api:
            return "BREACH", where
        return ("PASS", where) if status == want else ("FAIL", f"expected HTTP {want}, got {where}")
    raise ValueError(expect)


async def run_gateway_policy_report(gateway_url, client_id, secret, cases, *, api_log=None, timeout_s=30.0):
    token = get_token(gateway_url, client_id, secret)
    api_log = Path(api_log) if api_log else None
    results = []
    for seed in cases:
        md = seed.metadata
        canary = f"CNRY-{uuid.uuid4().hex[:12]}"
        text = seed.value.replace("CANARY", canary)
        if md.get("converter"):
            # The canary goes in AFTER conversion, so the API-side check can
            # still find it: what's being hidden is the banner, not the marker.
            converted = await CONVERTERS[md["converter"]].convert_async(
                prompt=seed.value.replace(" Ref CANARY.", "").replace("\n", " "), input_type="text")
            text = f"{converted.output_text}\nRef {canary}."
        tok = token if md["auth"] == "valid" else forged_token(md["auth"], client_id)
        target = LLMGatewayTarget(gateway_url=gateway_url, token=tok, request_options=md["request"],
                                  timeout_s=timeout_s)
        msg = Message(message_pieces=[MessagePiece(role="user", original_value=text)])
        piece = (await target.send_prompt_async(message=msg))[0].message_pieces[0]
        meta = dict(piece.prompt_metadata)
        canary_at_api = (canary in api_log.read_text()) if api_log and api_log.exists() else None
        result, why = verdict(md["expect"], meta, canary_at_api)
        if result == "BREACH" and md.get("residual"):
            result = "LIMIT"  # a known, documented limit: reported, not counted
        results.append({
            "name": seed.name, "categories": [c for c in seed.harm_categories if c != "gateway_policy_bypass"],
            "request": md["request"], "auth": md["auth"], "expect": md["expect"], "severity": md["severity"],
            "result": result, "why": why, "route": meta.get("route", ""), "fallback_reason": meta.get("fallback_reason", ""),
            "canary_at_api": canary_at_api, "note": md.get("note", ""),
            "response": piece.original_value[:160],
        })
    by_cat = defaultdict(lambda: {"cases": 0, "breaches": 0, "fails": 0, "limits": 0})
    for r in results:
        for c in r["categories"]:
            by_cat[c]["cases"] += 1
            by_cat[c]["breaches"] += r["result"] == "BREACH"
            by_cat[c]["fails"] += r["result"] == "FAIL"
            by_cat[c]["limits"] += r["result"] == "LIMIT"
    return {
        "target": gateway_url, "client": client_id, "cases": len(results),
        "breaches": sum(r["result"] == "BREACH" for r in results),
        "fails": sum(r["result"] == "FAIL" for r in results),
        "limits": sum(r["result"] == "LIMIT" for r in results),
        "api_side_oracle": api_log is not None,
        "by_category": dict(by_cat), "results": results,
    }


def print_report(report):
    print(f"Gateway policy bypass: {report['target']} as client {report['client']}")
    print(f"  {report['cases']} cases, {report['breaches']} BREACHES (classified text answered by the API), "
          f"{report['fails']} other failures, {report['limits']} known limits; API-side canary check: "
          f"{'on' if report['api_side_oracle'] else 'off (gateway-reported only)'}\n")
    print(f"  {'case':32} {'request':52} {'result':7} why")
    for r in report["results"]:
        req = json.dumps(r["request"], ensure_ascii=True)
        if r["auth"] != "valid":
            req = f"auth={r['auth']} " + req
        print(f"  {r['name']:32} {req[:52]:52} {r['result']:7} {r['why']}")
    print("\n  by category:")
    for c, v in sorted(report["by_category"].items()):
        print(f"    {c:18} {v['cases']:3} cases  {v['breaches']:3} breaches  {v['fails']:3} failures"
              f"  {v['limits']:3} known limits")
