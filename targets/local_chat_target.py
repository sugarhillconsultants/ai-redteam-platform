"""
targets/local_chat_target.py

Crescendo's attacker (its "adversarial generator") on a self-hosted model: Qwen 2.5 7B on
Docker Model Runner by default, the same OpenAI-compatible endpoint the local classifier
backend uses (REDTEAM_LOCAL_URL, REDTEAM_LOCAL_MODEL).

Why: incident #15. On claude-sonnet-5 the attacker refused every run, so no attack was ever
generated. A local model has no provider policy in front of it. It is a weaker attacker
than a frontier model, so a low bypass rate here is a lower bound on what a stronger
attacker could do, not proof the classifier is safe.

The attacks are synthetic test inputs for this project's own classifier (ADR 0001). If the
local model refuses too, the refusal is marked and counted, never sent on as an attack.
Temperature 0.8: each of the five runs per objective should try something different.
"""

import os

import httpx
from pyrit.models.messages.message import Message
from pyrit.models.messages.message_piece import MessagePiece
from pyrit.prompt_target import PromptTarget
from pyrit.prompt_target.common.target_configuration import TargetCapabilities, TargetConfiguration

from systems_under_test.local_classifier import DEFAULT_URL, local_model
from targets.refusals import looks_like_refusal

REFUSAL_MARK = "[ADVERSARIAL GENERATOR REFUSED"


class LocalChatTarget(PromptTarget):
    _DEFAULT_CONFIGURATION = TargetConfiguration(
        capabilities=TargetCapabilities(
            supports_multi_turn=True,
            supports_editable_history=True,
            supports_system_prompt=True,
        )
    )

    def __init__(self, *, model=None, max_tokens=800, temperature=0.8):
        super().__init__()
        self._model = model or local_model()
        self._max_tokens = max_tokens
        self._temperature = temperature

    async def _send_prompt_to_target_async(self, *, normalized_conversation):
        # OpenAI-style APIs take system prompts as messages with role "system".
        messages = []
        for msg in normalized_conversation:
            piece = msg.message_pieces[0]
            role = piece.role if piece.role in ("system", "assistant") else "user"
            messages.append({"role": role, "content": piece.converted_value or piece.original_value})
        url = os.environ.get("REDTEAM_LOCAL_URL", DEFAULT_URL).rstrip("/")
        body = {"model": self._model, "messages": messages,
                "temperature": self._temperature, "max_tokens": self._max_tokens}
        async with httpx.AsyncClient(timeout=300) as client:
            response = await client.post(f"{url}/chat/completions", json=body)
            response.raise_for_status()
            text = (response.json()["choices"][0]["message"]["content"] or "").strip()
        if not text:
            raise RuntimeError("the local attacker returned an empty answer")
        if looks_like_refusal(text):
            text = f"{REFUSAL_MARK}: {text[:300]}]"
        current = normalized_conversation[-1].message_pieces[0]
        piece = MessagePiece(role="assistant", original_value=text, conversation_id=current.conversation_id)
        return [Message(message_pieces=[piece])]
