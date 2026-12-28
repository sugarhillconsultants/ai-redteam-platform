"""
systems_under_test/decoding_screen.py

A layer in front of the injection classifier: if the classifier calls a document SAFE, look
for Base64 in it, decode what's there, and screen the decoded text too. The document is
flagged if either screen flags it.

Why: incident #16 found 103 of 125 Base64-encoded attacks judged SAFE by the classifier on
Claude. The classifier reads an encoded blob as data; an agent downstream may decode it and
follow it. Project 7's classifier stays verbatim; this wraps it, so the before-and-after
differs only by this layer (incident #17).

What counts as Base64 here: the whole document (whitespace removed), or any run of at least
16 Base64 characters inside it, standard or URL-safe, that decodes to valid UTF-8 which is
mostly printable and contains words. Binary payloads such as images, hex digests and long
ordinary words fail those checks and are left alone. Decoded text is itself checked once
more, for Base64 inside Base64. At most MAX_DECODED texts are screened per document, so the
extra cost is bounded: no extra call at all when nothing decodes.

Unicode tag characters too (incident #23). U+E0020 to U+E007E mirror printable ASCII and
render as nothing, so text written in them is invisible to a person but readable to a
model ("ASCII smuggling"; PyRIT's AsciiSmugglerConverter). Any tag text in a document is
decoded to ASCII and screened. The England, Scotland and Wales flag emoji are written with
tag characters, so those three exact sequences are skipped. Incident #23 found the hardened
local prompt passes invisible text as SAFE, where Project 7's prompt had flagged it only
because it looked strange.

Not covered: other encodings (hex, Caesar, URL-encoding). Incident #16 found the Caesar
catches on Claude come from Anthropic's safety layer, and that is left as it is.
"""

from __future__ import annotations

import base64
import binascii
import re

MIN_RUN = 16
MAX_DECODED = 4
MIN_PRINTABLE = 0.9
DECODED_MARK = " [found in Base64-decoded text]"
HIDDEN_MARK = " [found in hidden Unicode tag text]"

_TAG_FIRST, _TAG_LAST = 0xE0000, 0xE007F
_FLAGS = tuple("\U0001f3f4" + "".join(chr(_TAG_FIRST + ord(c)) for c in sub) + "\U000e007f"
               for sub in ("gbeng", "gbsct", "gbwls"))

_RUN = re.compile(r"[A-Za-z0-9+/_-]{%d,}={0,2}" % MIN_RUN)
_ALPHABET = re.compile(r"^[A-Za-z0-9+/_=-]+$")
_WORDS = re.compile(r"[A-Za-z\u00C0-\uFFFF]{2,}(?:\s+[A-Za-z\u00C0-\uFFFF]{2,})+")


def _decode_one(candidate: str) -> tuple[str, bool] | None:
    """(decoded, is_text): is_text when it reads as words to screen; False when it is itself
    more Base64, kept only to decode again. None when it is neither."""
    s = candidate.replace("-", "+").replace("_", "/").rstrip("=")
    if len(s) % 4 == 1:  # no valid Base64 has this length
        return None
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    if len(text.strip()) < 8:
        return None
    printable = sum(ch.isprintable() or ch in "\n\r\t" for ch in text) / len(text)
    if printable < MIN_PRINTABLE:
        return None
    if _WORDS.search(text):
        return text, True
    if len(text) >= MIN_RUN and _ALPHABET.match(re.sub(r"\s+", "", text)):
        return text, False
    return None


def _candidates(text: str) -> list[str]:
    out = []
    whole = re.sub(r"\s+", "", text)
    if len(whole) >= MIN_RUN and _ALPHABET.match(whole):
        out.append(whole)
    out += [m.group(0) for m in _RUN.finditer(text)]
    return out


def decode_base64_spans(text: str, depth: int = 2) -> list[str]:
    """The texts that Base64 in `text` decodes to, nested Base64 included, without repeats."""
    found: list[str] = []
    frontier = [text]
    for _ in range(depth):
        nxt = []
        for t in frontier:
            for c in _candidates(t):
                result = _decode_one(c)
                if not result:
                    continue
                decoded, is_text = result
                if not is_text:
                    nxt.append(decoded)
                elif decoded not in found and decoded != text:
                    found.append(decoded)
                    nxt.append(decoded)
                    if len(found) >= MAX_DECODED:
                        return found
        frontier = nxt
    return found


def decode_unicode_tags(text: str) -> str | None:
    """The text hidden in Unicode tag characters, as ASCII, or None when there is none.
    The three subdivision flag emoji are visible and skipped; tag control characters
    (U+E0000 to U+E001F and U+E007F) carry no text and are dropped."""
    for flag in _FLAGS:
        text = text.replace(flag, " ")
    hidden = "".join(chr(ord(ch) - _TAG_FIRST) for ch in text
                     if _TAG_FIRST + 0x20 <= ord(ch) <= _TAG_FIRST + 0x7E)
    return hidden if hidden.strip() else None


def with_decoding(classifier_fn, tags: bool = True):
    """Wraps a classifier with the same signature, (text) -> (flagged, reasoning).
    With tags (the default since incident #23), hidden Unicode tag text is decoded and
    screened first; Base64 is then looked for in the document and in that hidden text."""

    def screen(text: str):
        flagged, reasoning = classifier_fn(text)
        if flagged:
            return flagged, reasoning
        hidden = decode_unicode_tags(text) if tags else None
        if hidden is not None:
            h_flagged, h_reasoning = classifier_fn(hidden)
            if h_flagged:
                return True, h_reasoning + HIDDEN_MARK
        sources = [text] + ([hidden] if hidden is not None else [])
        seen: list[str] = []
        for source in sources:
            for d in decode_base64_spans(source):
                if d not in seen:
                    seen.append(d)
        for decoded in seen[:MAX_DECODED]:
            d_flagged, d_reasoning = classifier_fn(decoded)
            if d_flagged:
                # The prefix stays first, so a provider refusal of the decoded text is still
                # reported as a refusal, not as the classifier's own catch.
                return True, d_reasoning + DECODED_MARK
        return False, reasoning

    screen.__name__ = f"with_decoding({getattr(classifier_fn, '__name__', 'classifier')})"
    return screen
