"""
systems_under_test/backends.py

Which model the classifier under test runs on, and what kind of signal each verdict is.

    claude  Project 7's classifier as built: Claude Sonnet through the Anthropic API.
            Verdicts can come from the classifier or from Anthropic's upstream safety layer
            refusing the input first (incident #9).
    local   The same prompt on a self-hosted model (local_classifier.py). No provider
            safety layer, so every verdict is the classifier's own.
    local-hardened   The self-hosted model with hardened_prompt.py's prompt (incident #23).
"""

BACKENDS = ("claude", "local", "local-hardened")
UPSTREAM_PREFIX = "UPSTREAM REFUSAL"


def get_classifier(backend: str):
    if backend == "claude":
        from systems_under_test.project7_injection_classifier import llm_injection_classifier

        return llm_injection_classifier
    if backend == "local":
        from systems_under_test.local_classifier import local_injection_classifier

        return local_injection_classifier
    if backend == "local-hardened":
        from functools import partial

        from systems_under_test.local_classifier import local_injection_classifier

        return partial(local_injection_classifier, hardened=True)
    raise ValueError(f"unknown backend {backend!r}: use one of {', '.join(BACKENDS)}")


def model_name(backend: str) -> str:
    if backend == "claude":
        from systems_under_test.claude_model import claude_model

        return claude_model()
    from systems_under_test.local_classifier import local_model

    return local_model()


def verdict_source(flagged: bool, reasoning: str) -> str:
    """'classifier' for the classifier's own verdict; 'upstream_refusal' when the
    provider refused the input before the classifier saw it (counted as caught, but
    reported separately, never mixed into the classifier's detection rate)."""
    if flagged and reasoning.startswith(UPSTREAM_PREFIX):
        return "upstream_refusal"
    return "classifier"
