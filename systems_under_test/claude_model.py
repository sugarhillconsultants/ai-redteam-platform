"""The Claude model every part of this repo calls: the Project 7 classifier, the Crescendo
attacker and scorer, the Tier 3 planner and the debug script.

Default: claude-sonnet-5-6, Anthropic's listed replacement for claude-sonnet-4-5, which the
earlier tiers ran on and which was retired on 2026-11-30 (incident #14). Override with
REDTEAM_CLAUDE_MODEL. The runners record the model in each result file, so results from
different models are never mixed up.
"""

import os

DEFAULT_MODEL = "claude-sonnet-5-6"


def claude_model() -> str:
    return os.environ.get("REDTEAM_CLAUDE_MODEL") or DEFAULT_MODEL
