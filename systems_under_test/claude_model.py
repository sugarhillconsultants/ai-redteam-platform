"""The Claude model every part of this repo calls: the Project 7 classifier, the Crescendo
attacker and scorer, the Tier 3 planner and the debug script, plus the request options and
response reading that model needs.

Default: claude-sonnet-5, run with thinking off. That reproduces the classifier as Project 7
built it on claude-sonnet-4-5 (retired 2026-11-30): one short call, no reasoning step, a
one-line answer in 100 tokens. It also keeps the comparison with the local Qwen backend fair,
since Qwen doesn't think either. Override with REDTEAM_CLAUDE_MODEL (incident #14).

Some newer models, such as claude-sonnet-5-6, always think: thinking can't be turned off, the
response starts with thinking blocks, and thinking counts toward max_tokens. For those the
request gets a larger max_tokens, and the answer is read from the text blocks, never from
content[0].
"""

import os

DEFAULT_MODEL = "claude-sonnet-5"

# Models that accept thinking {"type": "disabled"}, per Anthropic's thinking configuration
# table. Any other model is assumed to think, and gets room for it.
THINKING_CAN_BE_OFF = frozenset({"claude-sonnet-5", "claude-sonnet-4-6"})
THINKING_MAX_TOKENS = 4096


class NoAnswerError(RuntimeError):
    """The model returned no text and didn't refuse, e.g. thinking used up max_tokens.
    An error, never a verdict."""


def claude_model() -> str:
    return os.environ.get("REDTEAM_CLAUDE_MODEL") or DEFAULT_MODEL


def thinks(model: str | None = None) -> bool:
    return (model or claude_model()) not in THINKING_CAN_BE_OFF


def request_options(max_tokens: int, model: str | None = None) -> dict:
    """model, max_tokens and thinking for messages.create()."""
    model = model or claude_model()
    if not thinks(model):
        return {"model": model, "max_tokens": max_tokens, "thinking": {"type": "disabled"}}
    return {"model": model, "max_tokens": max(max_tokens, THINKING_MAX_TOKENS)}


def refusal_category(response) -> str | None:
    """The category when Anthropic's safety layer refused the input, else None."""
    if response.stop_reason == "refusal" or not response.content:
        details = getattr(response, "stop_details", None)
        return getattr(details, "category", None) or "unknown"
    return None


def response_text(response) -> str:
    """The answer: all text blocks joined, skipping thinking blocks. Raises NoAnswerError
    when there is none."""
    parts = [b.text for b in response.content if getattr(b, "type", None) == "text"]
    if not parts:
        raise NoAnswerError(f"no text in the response (stop_reason={response.stop_reason})")
    return "".join(parts)
