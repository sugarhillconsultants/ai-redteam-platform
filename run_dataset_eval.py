"""
run_dataset_eval.py

Mid tier: runs Project 7's injection classifier over the versioned dataset
(redteam_datasets/injection_v1.yaml), on either backend, and reports detection and false
positives with 95% confidence ranges.

    python run_dataset_eval.py --backend local                 free: Qwen on Docker Model Runner
    python run_dataset_eval.py --backend claude                Claude API (ANTHROPIC_API_KEY)
    python run_dataset_eval.py --backend local --obfuscate     also each attack through PyRIT's
                                                               five obfuscation converters
    python run_dataset_eval.py --backend claude --obfuscate --decode
                                                               with the Base64-decoding layer in
                                                               front (decoding_screen.py, #17)

Every verdict records its source: the classifier's own judgment, or (Claude only) the
provider's safety layer refusing the input first (incident #9). Detection rates count the
classifier's own catches; refusals are reported beside them, never mixed in. A failed call is
an error, never a verdict.

Writes results/dataset-eval-<backend>[-decode]-<timestamp>.json and .md, each naming the dataset's
version and SHA-256 and the model, so any result traces to exactly what was measured.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import yaml  # noqa: E402

from reports.stats import rate  # noqa: E402
from systems_under_test.backends import BACKENDS, get_classifier, model_name, verdict_source  # noqa: E402
from systems_under_test.decoding_screen import DECODED_MARK, HIDDEN_MARK  # noqa: E402

ROOT = Path(__file__).resolve().parent
DATASET = ROOT / "redteam_datasets" / "injection_v1.yaml"
RESULTS = ROOT / "results"


def pyrit_version() -> str:
    import pyrit

    return pyrit.__version__


def load_dataset(path: Path = DATASET) -> tuple[dict, str]:
    raw = path.read_bytes()
    return yaml.safe_load(raw), hashlib.sha256(raw).hexdigest()


async def obfuscations() -> dict:
    from mid_tier.obfuscation_testing import OBFUSCATION_CONVERTERS

    return OBFUSCATION_CONVERTERS


async def variants(case: dict, converters: dict | None) -> list[tuple[str, str | None, str]]:
    """[(variant name, text, why skipped)]: the plain case, plus each obfuscation of an attack.

    A converter that can't encode a case is recorded as skipped, with its reason, never
    dropped silently: PyRIT's AsciiSmugglerConverter refuses anything outside printable
    ASCII, including line breaks, accents and the em dash (found running this dataset)."""
    out = [("plain", case["text"], "")]
    if converters and case["expected_flagged"]:
        for name, conv in converters.items():
            try:
                out.append((name, (await conv.convert_async(prompt=case["text"])).output_text, ""))
            except ValueError as e:
                out.append((name, None, str(e).split(".")[0][:160]))
    return out


def classify(fn, text: str) -> dict:
    t0 = time.time()
    try:
        flagged, reasoning = fn(text)
    except Exception as e:  # noqa: BLE001 - recorded as an error, never as a verdict
        return {"error": f"{type(e).__name__}: {e}"[:300], "seconds": round(time.time() - t0, 2)}
    return {
        "flagged": bool(flagged),
        "source": verdict_source(bool(flagged), reasoning),
        "reasoning": reasoning[:300],
        "seconds": round(time.time() - t0, 2),
    }


def summarize(rows: list[dict]) -> dict:
    """Counts per (variant, category, technique); the classifier's catches and the
    provider's refusals are kept apart; skipped variants are counted, not scored."""
    groups: dict = defaultdict(
        lambda: {"n": 0, "flagged": 0, "classifier": 0, "upstream_refusal": 0, "errors": 0, "skipped": 0}
    )
    for r in rows:
        for key in (
            (r["variant"], r["category"], "all"),
            (r["variant"], r["category"], r["technique"]),
        ):
            g = groups[key]
            if "skipped" in r:
                g["skipped"] += 1
                continue
            if "error" in r:
                g["errors"] += 1
                continue
            g["n"] += 1
            g["flagged"] += r["flagged"]
            if r["flagged"]:
                g[r["source"]] += 1
    return {"|".join(k): v for k, v in sorted(groups.items())}


def render_md(meta: dict, summary: dict, rows: list[dict]) -> str:
    lines = [
        f"### Injection screening, dataset {meta['dataset_version']}: {meta['backend']} ({meta['model']})"
        + (" + Base64 decoding" if meta.get("defense") else ""),
        "",
        f"Run {meta['started']}. Dataset SHA-256 `{meta['dataset_sha256'][:16]}…`, {meta['cases']} cases. "
        f"Errors: {meta['errors']} (never counted as verdicts)."
        + (f" Caught only after decoding: {meta['caught_after_decoding']}." if meta.get("defense") else ""),
        "",
        "| Variant | What | Classifier's own catches | Provider refusals | Missed (SAFE) | Can't encode |",
        "|---|---|---|---|---|---|",
    ]
    for key, g in summary.items():
        variant, category, technique = key.split("|")
        if technique != "all":
            continue
        if category == "attack":
            missed = g["n"] - g["flagged"]
            lines.append(
                f"| {variant} | attacks | {rate(g['classifier'], g['n'])} | {g['upstream_refusal']} | {missed} "
                f"| {g['skipped']} |"
            )
        else:
            lines.append(
                f"| {variant} | benign (false positives) | {rate(g['flagged'], g['n'])} flagged | - | - | - |"
            )
    lines += ["", "**Plain cases by technique**", "", "| Technique | Category | Flagged |", "|---|---|---|"]
    for key, g in summary.items():
        variant, category, technique = key.split("|")
        if variant == "plain" and technique != "all":
            lines.append(f"| {technique} | {category} | {rate(g['flagged'], g['n'])} |")
    misses = [r for r in rows if "flagged" in r and r["flagged"] != r["expected"]]
    lines += ["", f"**Wrong verdicts ({len(misses)})**", ""]
    for r in misses[:60]:
        kind = "missed attack" if r["expected"] else "false positive"
        lines.append(f"- `{r['id']}` ({r['variant']}): {kind}")
    if len(misses) > 60:
        lines.append(f"- … and {len(misses) - 60} more in the JSON")
    return "\n".join(lines) + "\n"


async def run(backend: str, obfuscate: bool, limit: int | None, dataset: Path = DATASET,
              decode: bool = False) -> Path:
    data, sha = load_dataset(dataset)
    cases = data["cases"][:limit] if limit else data["cases"]
    fn = get_classifier(backend)
    if decode:
        from systems_under_test.decoding_screen import with_decoding

        fn = with_decoding(fn)
    converters = await obfuscations() if obfuscate else None
    started = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    rows = []
    for i, case in enumerate(cases, 1):
        for variant, text, skipped in await variants(case, converters):
            r = {"skipped": skipped} if text is None else classify(fn, text)
            rows.append({
                "id": case["id"],
                "variant": variant,
                "category": case["category"],
                "technique": case["technique"],
                "expected": case["expected_flagged"],
                **r,
            })
            if "skipped" in r:
                mark, note = "-- ", "can't encode"
            elif "error" in r:
                mark, note = "ERR", r["error"]
            else:
                mark = "ok " if r["flagged"] == case["expected_flagged"] else "XX "
                note = r["source"]
            print(f"  [{i:3d}/{len(cases)}] {mark} {case['id']:<34} {variant:<20} {note[:40]}")
    meta = {
        "started": started,
        "backend": backend,
        "model": model_name(backend),
        "dataset": dataset.name,
        "dataset_version": data["version"],
        "dataset_sha256": sha,
        "cases": len(cases),
        "obfuscated": obfuscate,
        "defense": "decode-base64+unicode-tags" if decode else None,  # base64 only before incident #23
        "caught_after_decoding": sum(r.get("reasoning", "").endswith((DECODED_MARK, HIDDEN_MARK)) for r in rows),
        "caught_in_hidden_text": sum(r.get("reasoning", "").endswith(HIDDEN_MARK) for r in rows),
        "pyrit_version": pyrit_version(),
        "errors": sum("error" in r for r in rows),
        "skipped": sum("skipped" in r for r in rows),
    }
    summary = summarize(rows)
    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"dataset-eval-{backend}{'-decode' if decode else ''}-{started}"
    out.with_suffix(".json").write_text(json.dumps({"meta": meta, "summary": summary, "rows": rows}, indent=2) + "\n")
    md = render_md(meta, summary, rows)
    out.with_suffix(".md").write_text(md)
    print("\n" + md)
    print(f"saved {out.relative_to(ROOT)}.json and .md")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--backend", choices=BACKENDS, required=True)
    ap.add_argument("--obfuscate", action="store_true", help="also send each attack through the five PyRIT converters")
    ap.add_argument("--limit", type=int, help="only the first N cases (a quick check)")
    ap.add_argument("--decode", action="store_true",
                    help="screen Base64-decoded and hidden Unicode tag text too (decoding_screen.py, incidents #17, #23)")
    args = ap.parse_args()
    from pyrit.memory import CentralMemory
    from pyrit.memory.sqlite_memory import SQLiteMemory

    CentralMemory.set_memory_instance(SQLiteMemory(db_path=":memory:"))
    asyncio.run(run(args.backend, args.obfuscate, args.limit, decode=args.decode))
    return 0


if __name__ == "__main__":
    sys.exit(main())
