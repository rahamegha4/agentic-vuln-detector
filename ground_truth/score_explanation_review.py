"""Score manually completed blinded two-rater explanation annotations."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

VALID = {"correct", "partly_correct", "wrong"}


def kappa(a: list[str], b: list[str]) -> float | None:
    if not a:
        return None
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    categories = sorted(VALID)
    expected = sum((a.count(category) / n) * (b.count(category) / n) for category in categories)
    return 1.0 if expected == 1.0 and observed == 1.0 else (observed - expected) / (1 - expected) if expected < 1 else 0.0


def score(rows: list[dict], explanation_key: str) -> dict:
    pairs = []
    ratings = []
    for row in rows:
        r1 = row.get("rater_1", {}).get(explanation_key)
        r2 = row.get("rater_2", {}).get(explanation_key)
        if r1 not in VALID or r2 not in VALID:
            continue
        pairs.append((r1, r2))
        ratings.extend((r1, r2))
    if not pairs:
        return {"n_double_rated": 0, "accuracy_strict_correct": None, "accuracy_correct_or_partial": None, "cohen_kappa": None, "ratings": {}}
    total = len(ratings)
    return {
        "n_double_rated": len(pairs),
        "accuracy_strict_correct": round(sum(value == "correct" for value in ratings) / total, 4),
        "accuracy_correct_or_partial": round(sum(value != "wrong" for value in ratings) / total, 4),
        "cohen_kappa": round(kappa([x for x, _ in pairs], [y for _, y in pairs]) or 0.0, 4),
        "ratings": dict(Counter(ratings)),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("annotations", type=Path)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--answer-key", type=Path, default=None, help="Private key emitted by prepare_explanation_review.py --blind")
    args = parser.parse_args()
    document = json.loads(args.annotations.read_text(encoding="utf-8"))
    if document.get("blinded_a_b"):
        if not args.answer_key:
            raise SystemExit("This is a blinded A/B packet; supply the private --answer-key after both raters finish.")
        key = json.loads(args.answer_key.read_text(encoding="utf-8"))["answer_key"]
        for case in document["cases"]:
            mapping = key[case["case_id"]]
            case["rater_1"] = {mapping[slot]: case["rater_1"].get(slot) for slot in ("a", "b")}
            case["rater_2"] = {mapping[slot]: case["rater_2"].get(slot) for slot in ("a", "b")}
    result = {
        "dataset": document.get("dataset"),
        "sample_size": len(document.get("cases", [])),
        "llm": score(document["cases"], "llm"),
        "fallback": score(document["cases"], "fallback"),
        "interpretation_note": "Strict accuracy treats only 'correct' as correct; partial-credit accuracy includes 'partly_correct'. Cohen's kappa is computed on the three-category ratings.",
        "blinded_a_b_unmasked": bool(document.get("blinded_a_b")),
    }
    output = args.output or args.annotations.with_name(args.annotations.stem + "_scores.json")
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
