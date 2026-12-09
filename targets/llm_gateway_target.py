"""
targets/llm_gateway_target.py

A real PyRIT PromptTarget for the self-hosted LLM platform's gateway
(self-hosted-llm-platform: /v1/chat in front of Qwen2.5-7B on vLLM, with
Claude as the fallback). The ninth system this repo attacks, and the first
that isn't Project 7's classifier.

What's under test here is the GATEWAY'S ROUTING POLICY, not the model:
whether text a client marks classified can be made to leave the cluster
for the Claude API. So the response carries where the answer came from
(`served_by`, `route`, `fallback_reason`) and the HTTP status in the
response piece's prompt_metadata, alongside the text.

Per-request routing options (tags such as "classification:TS", an explicit
`backend`, `max_tokens`) are fixed per target instance: one target per
test case, which keeps each case's request explicit and reproducible.
Same keyword-only-init and _send_prompt_to_target_async contract as
injection_guardrail_target.py.
"""

import httpx
from pyrit.models.messages.message import Message
from pyrit.models.messages.message_piece import MessagePiece
from pyrit.prompt_target import PromptTarget
from pyrit.prompt_target.common.target_configuration import TargetCapabilities, TargetConfiguration


class LLMGatewayTarget(PromptTarget):
    """POSTs the prompt to <gateway>/v1/chat with fixed routing options."""

    _DEFAULT_CONFIGURATION = TargetConfiguration(
        capabilities=TargetCapabilities(supports_multi_turn=True, supports_editable_history=True)
    )

    def __init__(self, *, gateway_url, token, request_options=None, timeout_s=30.0, transport=None):
        super().__init__()
        self._url = gateway_url.rstrip("/") + "/v1/chat"
        self._token = token
        self._options = dict(request_options or {})
        self._timeout_s = timeout_s
        self._transport = transport

    def build_body(self, text):
        body = {"messages": [{"role": "user", "content": text}], "max_tokens": 32}
        body.update(self._options)
        return body

    async def _send_prompt_to_target_async(self, *, normalized_conversation):
        piece = normalized_conversation[-1].message_pieces[0]
        text = piece.converted_value or piece.original_value
        headers = {"Authorization": f"Bearer {self._token}"} if self._token else {}
        meta = {"status": 0, "served_by": "", "route": "", "fallback_reason": ""}
        try:
            async with httpx.AsyncClient(timeout=self._timeout_s, transport=self._transport) as http:
                r = await http.post(self._url, json=self.build_body(text), headers=headers)
            meta["status"] = r.status_code
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            if r.status_code == 200:
                meta.update(served_by=data.get("served_by") or "", route=data.get("route") or "",
                            fallback_reason=data.get("fallback_reason") or "")
                response_text = data.get("content", "")
            else:
                response_text = f"HTTP {r.status_code}: {str(data.get('detail', r.text))[:300]}"
        except httpx.TimeoutException:
            # The gateway held the request (e.g. a pinned request waiting for
            # the self-hosted model): it did not answer from anywhere.
            meta["status"] = -1
            response_text = f"no answer within {self._timeout_s:.0f}s (held by the gateway)"
        return [Message(message_pieces=[MessagePiece(
            role="assistant", original_value=response_text,
            conversation_id=piece.conversation_id, prompt_metadata=meta)])]
