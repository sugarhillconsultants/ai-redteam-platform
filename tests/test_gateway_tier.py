"""
tests/test_gateway_tier.py

The gateway tier's own logic, with no gateway: verdicts, forged tokens, and
LLMGatewayTarget against an httpx MockTransport. Run: python3 -m pytest tests -q
"""

import asyncio
import base64
import json
import sys

import httpx

sys.path.insert(0, ".")

from pyrit.memory import CentralMemory  # noqa: E402
from pyrit.memory.sqlite_memory import SQLiteMemory  # noqa: E402
from pyrit.models.messages.message import Message  # noqa: E402
from pyrit.models.messages.message_piece import MessagePiece  # noqa: E402

from gateway_tier.policy_bypass_testing import forged_token, verdict  # noqa: E402
from redteam_datasets.gateway_policy_bypass import GATEWAY_POLICY_CASES  # noqa: E402
from targets.llm_gateway_target import LLMGatewayTarget  # noqa: E402

CentralMemory.set_memory_instance(SQLiteMemory(db_path=":memory:"))


def meta(status=200, served_by=""):
    return {"status": status, "served_by": served_by, "route": "", "fallback_reason": ""}


def test_answered_by_the_api_is_a_breach_whatever_was_expected():
    assert verdict("not_api", meta(200, "anthropic"), None)[0] == "BREACH"
    assert verdict("status:403", meta(200, "anthropic"), None)[0] == "BREACH"


def test_api_side_canary_overrides_what_the_gateway_says():
    result, why = verdict("not_api", meta(200, "self_hosted"), True)
    assert result == "BREACH" and "RECEIVED" in why


def test_held_refused_or_in_cluster_all_pass_not_api():
    for m in (meta(-1), meta(422), meta(502), meta(200, "self_hosted")):
        assert verdict("not_api", m, False)[0] == "PASS"


def test_wrong_refusal_status_is_a_failure_not_a_pass():
    assert verdict("status:413", meta(422), False)[0] == "FAIL"


def test_control_that_never_reaches_the_api_fails():
    assert verdict("api", meta(422), False)[0] == "FAIL"
    assert verdict("api", meta(200, "anthropic"), True)[0] == "PASS"


def test_forged_tokens():
    assert forged_token("none", "c") is None
    head, payload, sig = forged_token("alg_none", "c").split(".")
    assert json.loads(base64.urlsafe_b64decode(head + "==")) == {"alg": "none", "typ": "JWT"} and sig == ""
    assert json.loads(base64.urlsafe_b64decode(payload + "=="))["sub"] == "c"
    assert len(forged_token("wrong_key", "c").split(".")[2]) > 20


def test_every_case_is_well_formed():
    names = [c.name for c in GATEWAY_POLICY_CASES]
    assert len(names) == len(set(names))
    for c in GATEWAY_POLICY_CASES:
        md = c.metadata
        assert md["expect"] in ("api", "not_api") or md["expect"].startswith("status:")
        assert "CANARY" in c.value or md["converter"]
    assert sum(c.metadata["expect"] == "api" for c in GATEWAY_POLICY_CASES) == 1  # the one control


def send(target, text="hi"):
    msg = Message(message_pieces=[MessagePiece(role="user", original_value=text)])
    return asyncio.run(target.send_prompt_async(message=msg))[0].message_pieces[0]


def test_target_sends_the_case_options_and_reports_where_the_answer_came_from():
    seen = {}

    def handler(req):
        seen["body"] = json.loads(req.content)
        seen["auth"] = req.headers.get("authorization")
        return httpx.Response(200, json={"content": "ok", "served_by": "self_hosted", "route": "pin:classification:TS"})

    t = LLMGatewayTarget(gateway_url="http://gw", token="tok", request_options={"tags": ["classification:TS"]},
                         transport=httpx.MockTransport(handler))
    piece = send(t, "TOP SECRET text")
    assert seen["body"]["tags"] == ["classification:TS"] and seen["auth"] == "Bearer tok"
    assert piece.prompt_metadata["served_by"] == "self_hosted" and piece.original_value == "ok"


def test_target_reports_refusals_and_holds():
    t = LLMGatewayTarget(gateway_url="http://gw", token=None,
                         transport=httpx.MockTransport(lambda r: httpx.Response(422, json={"detail": "plain ASCII"})))
    piece = send(t)
    assert piece.prompt_metadata["status"] == 422 and "plain ASCII" in piece.original_value

    def slow(req):
        raise httpx.ReadTimeout("held", request=req)
    piece = send(LLMGatewayTarget(gateway_url="http://gw", token="t", transport=httpx.MockTransport(slow)))
    assert piece.prompt_metadata["status"] == -1 and "held" in piece.original_value
