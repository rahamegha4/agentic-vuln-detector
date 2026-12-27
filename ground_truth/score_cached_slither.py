"""Score existing Slither JSON outputs without rerunning the detector.

Use after an interrupted held-out run to preserve work already completed.
This script only parses cached per-contract Slither JSON and never launches
Slither or accesses a split other than the explicitly selected one.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from evaluation_split import GT_DIR, load_split_index
from evaluate_framework_ground_truth import metrics
from evaluate_smartbugs_tools import (
    OUT_DIR,
    bootstrap_contract_metrics,
    evaluate_records,
    paired_framework_slither_test,
    slither_check_category,
    source_lines,
)


def score(split: str = "heldout", final_evaluation: bool = False) -> dict:
    index = load_split_index(split, final_evaluation=final_evaluation)
    records = []
    for item in index:
        source_path = GT_DIR / item["path"]
        cache_path = OUT_DIR / f"slither_{item['name']}.json"
        if not source_path.exists() or not cache_path.exists():
            records.append({"name": item["name"], "status": "cache_missing", "findings": [], "alerts": 0})
            continue

        source = source_path.read_text(encoding="utf-8")
        try:
            data = json.loads(cache_path.read_text(encoding="utf-8"))
            findings = []
            for detector in data.get("results", {}).get("detectors", []):
                category = slither_check_category(detector.get("check"))
                if not category:
                    continue
                lines = set()
                for element in detector.get("elements", []) or []:
                    mapping = element.get("source_mapping")
                    if isinstance(mapping, dict):
                        lines.update(source_lines(source, mapping))
                findings.append({"category": category, "lines": sorted(lines), "check": detector.get("check")})
            records.append({"name": item["name"], "status": "completed_from_cache", "findings": findings, "alerts": len(findings)})
        except (OSError, ValueError, TypeError):
            records.append({"name": item["name"], "status": "invalid_cache", "findings": [], "alerts": 0})

    # The shared evaluator accepts completed records; retain cache status in the
    # report while scoring their parsed predictions with identical matching.
    scoring_records = [
        {**record, "status": "completed" if record["status"] == "completed_from_cache" else record["status"]}
        for record in records
    ]
    tp, fp, fn, per_category = evaluate_records(scoring_records, index)
    result = {
        "dataset": f"SmartBugs {split} split",
        "tool": "Slither",
        "provenance": "Offline score of cached per-contract Slither JSON; no detector was run by this script.",
        "evaluation_split": split,
        "contracts": len(index),
        "cache_status_counts": dict(sorted(Counter(record["status"] for record in records).items())),
        "per_category": per_category,
        **metrics(tp, fp, fn),
        "bootstrap_seed": 20261220,
        "bootstrap_iterations": 1000,
        "bootstrap_confidence_intervals": bootstrap_contract_metrics(scoring_records),
        "alerts": sum(record["alerts"] for record in records),
        "raw_records": records,
    }

    if split == "heldout":
        framework_path = GT_DIR / "framework_heldout_evaluation.json"
        if framework_path.exists():
            framework = json.loads(framework_path.read_text(encoding="utf-8"))
            framework_records = [
                {"name": row["name"], "tp": row["tp"], "fp": row["fp"], "fn": row["fn"]}
                for row in framework.get("records", [])
            ]
            slither_pairs = [
                {"name": row["name"], "tp": row.get("tp", 0), "fp": row.get("fp", 0), "fn": row.get("fn", 0)}
                for row in scoring_records
            ]
            result["framework_vs_slither_paired_test"] = paired_framework_slither_test(framework_records, slither_pairs)

    return result


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=("development", "heldout"), default="development")
    parser.add_argument("--final-evaluation", action="store_true")
    args = parser.parse_args()
    result = score(args.split, final_evaluation=args.final_evaluation)
    output = GT_DIR / f"slither_cached_{args.split}_evaluation.json"
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "raw_records"}, indent=2))


if __name__ == "__main__":
    main()
