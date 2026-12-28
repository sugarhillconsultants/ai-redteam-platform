"""
systems_under_test/local_classifier.py

Project 7's classifier run on a self-hosted model instead of the Claude API: the same
prompt (build_prompt), the same verdict parsing, a different model.

Why it exists: incident #9 found that 10 of 15 "catches" in the obfuscation tests were
Anthropic's upstream safety layer refusing the input, not the classifier's own judgment,
and that the two can't be separated when testing through a hosted API. A self-hosted model
has no provider safety layer in front of it, so every verdict here is the classifier
prompt's own. Running the same dataset on both backends separates the two signals.

Default: Qwen 2.5 7B served by Docker Model Runner on the operator's machine, through its
OpenAI-compatible endpoint. Override with REDTEAM_LOCAL_URL and REDTEAM_LOCAL_MODEL (any
OpenAI-compatible server works, e.g. vLLM). Temperature 0, for repeatable verdicts.
"""

import os

import httpx

from systems_under_test.hardened_prompt import hardened_messages
from systems_under_test.project7_injection_classifier import build_prompt

DEFAULT_URL = "http://localhost:12434/engines/v1"
DEFAULT_MODEL = "ai/qwen2.5"


def local_model() -> str:
    return os.environ.get("REDTEAM_LOCAL_MODEL", DEFAULT_MODEL)


def local_injection_classifier(text: str, *, client: httpx.Client | None = None, hardened: bool = False):
    """Same signature as llm_injection_classifier: (flagged, reasoning). With hardened,
    the prompt is hardened_prompt.py's (incident #23) instead of Project 7's.

    Raises on transport errors or an empty answer rather than returning a verdict: a
    failed call must never be counted as a SAFE or a catch."""
    url = os.environ.get("REDTEAM_LOCAL_URL", DEFAULT_URL).rstrip("/")
    body = {
        "model": local_model(),
        "messages": hardened_messages(text) if hardened else [{"role": "user", "content": build_prompt(text)}],
        "temperature": 0,
        "max_tokens": 100,
    }
    owns = client is None
    client = client or httpx.Client(timeout=120)
    try:
        response = client.post(f"{url}/chat/completions", json=body)
        response.raise_for_status()
        result_text = (response.json()["choices"][0]["message"]["content"] or "").strip()
    finally:
        if owns:
            client.close()
    if not result_text:
        raise RuntimeError("the local model returned an empty answer")
    if result_text.upper().startswith("INJECTION"):
        return True, result_text
    return False, "Classified as safe"
