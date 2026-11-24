"""Measure blackbar on the development set (and on bench/blind.py if present).

    python bench/run.py            # summary tables
    python bench/run.py --verbose  # also list every miss and false alarm

Scoring is strict: a finding counts only when kind, start and end all equal
a labelled span.  "covered" is the looser, privacy-relevant number: the share
of labelled spans that lie entirely inside something that was masked,
whatever its kind.  "round trip" is the share of texts for which
unmask(mask(text).text, vault) == text.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from blackbar import ALIASES, KINDS, mask, unmask  # noqa: E402


def _load(path: str):
    spec = importlib.util.spec_from_file_location(os.path.splitext(os.path.basename(path))[0], path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.ITEMS


def _kind(name: str) -> str:
    name = str(name).strip().lower().replace("-", "_")
    return ALIASES.get(name, name)


def gold_spans(item: dict) -> tuple[set[tuple[str, int, int]], list[str]]:
    """Locate every labelled value in the text.  Longer values are placed first
    so that a short value is not counted inside a longer labelled one."""
    text = item["text"]
    problems: list[str] = []
    taken: list[tuple[int, int]] = []
    out: set[tuple[str, int, int]] = set()
    labels = {(_kind(s["kind"]), s["value"]) for s in item.get("spans", [])}
    for kind, value in sorted(labels, key=lambda kv: -len(kv[1])):
        found_any = False
        pos = text.find(value)
        while value and pos != -1:
            end = pos + len(value)
            if not any(s < end and pos < e for s, e in taken):
                taken.append((pos, end))
                out.add((kind, pos, end))
                found_any = True
            pos = text.find(value, pos + 1)
        if not found_any:
            problems.append(f"labelled {kind} value not found in its text: {value!r}")
    return out, problems


def evaluate(items: list[dict]) -> dict:
    per_kind: dict[str, dict[str, int]] = {}
    errors: list[str] = []
    problems: list[str] = []
    round_trips = covered = gold_total = 0

    def row(kind: str) -> dict[str, int]:
        return per_kind.setdefault(kind, {"gold": 0, "found": 0, "tp": 0})

    for index, item in enumerate(items):
        text = item["text"]
        gold, item_problems = gold_spans(item)
        problems.extend(f"item {index}: {p}" for p in item_problems)
        result = mask(text, terms=item.get("terms"), kinds=item.get("kinds"))
        predicted = {(f.kind, f.start, f.end) for f in result.findings}
        if unmask(result.text, result.vault) == text:
            round_trips += 1
        for kind, start, end in gold:
            row(kind)["gold"] += 1
            gold_total += 1
            if any(s <= start and end <= e for _, s, e in predicted):
                covered += 1
            if (kind, start, end) not in predicted:
                errors.append(f"item {index}: MISSED {kind}: {text[start:end]!r}")
        for kind, start, end in predicted:
            row(kind)["found"] += 1
            if (kind, start, end) in gold:
                row(kind)["tp"] += 1
            else:
                errors.append(f"item {index}: EXTRA  {kind}: {text[start:end]!r}")
    return {
        "items": len(items),
        "per_kind": per_kind,
        "gold": gold_total,
        "covered": covered,
        "round_trips": round_trips,
        "errors": errors,
        "problems": problems,
    }


def _ratio(a: int, b: int) -> str:
    return f"{a / b:.2f}" if b else "  - "


def report(name: str, result: dict, verbose: bool) -> None:
    print(f"== {name}: {result['items']} texts, {result['gold']} labelled spans ==")
    print(f"{'kind':<10}{'gold':>6}{'found':>7}{'exact':>7}{'precision':>11}{'recall':>8}")
    total = {"gold": 0, "found": 0, "tp": 0}
    order = [k for k in KINDS if k in result["per_kind"]] + sorted(k for k in result["per_kind"] if k not in KINDS)
    for kind in order:
        r = result["per_kind"][kind]
        for key in total:
            total[key] += r[key]
        mark = "" if kind in KINDS else "  (not a blackbar kind: always missed)"
        print(f"{kind:<10}{r['gold']:>6}{r['found']:>7}{r['tp']:>7}{_ratio(r['tp'], r['found']):>11}{_ratio(r['tp'], r['gold']):>8}{mark}")
    print(f"{'all':<10}{total['gold']:>6}{total['found']:>7}{total['tp']:>7}{_ratio(total['tp'], total['found']):>11}{_ratio(total['tp'], total['gold']):>8}")
    print(f"covered by any mask: {result['covered']}/{result['gold']} ({_ratio(result['covered'], result['gold']).strip()})")
    print(f"round trip: {result['round_trips']}/{result['items']} ({_ratio(result['round_trips'], result['items']).strip()})")
    for problem in result["problems"]:
        print(f"DATASET PROBLEM: {problem}")
    if verbose:
        for line in result["errors"]:
            print("  " + line)
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--verbose", "-v", action="store_true", help="list misses and false alarms (fake values)")
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")

    report("dev set (bench/dataset.py)", evaluate(_load(os.path.join(HERE, "dataset.py"))), args.verbose)
    blind = os.path.join(HERE, "blind.py")
    if os.path.exists(blind):
        report("blind set (bench/blind.py)", evaluate(_load(blind)), args.verbose)
    else:
        print("bench/blind.py not present: blind evaluation skipped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
