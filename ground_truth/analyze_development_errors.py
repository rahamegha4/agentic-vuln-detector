"""Generate a development-only, auditable FP/FN root-cause review table.

Heuristics are triage suggestions, not adjudicated labels. Uncertain items remain
explicitly marked for human review; held-out sources/labels cannot be read here.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

from evaluation_split import GT_DIR, load_split_index

FRAMEWORK_PATH = GT_DIR / "framework_development_evaluation.json"
OUTPUT_PATH = GT_DIR / "development_error_analysis.json"


def line_context(source: str, line: int, radius: int = 5) -> str:
    lines = source.splitlines()
    start = max(1, line - radius)
    end = min(len(lines), line + radius)
    return "\n".join(f"{n}: {lines[n - 1]}" for n in range(start, end + 1))


def infer_cause(category: str, context: str, *, is_false_negative: bool) -> tuple[str, str]:
    text = context.lower()
    if re.search(r"pragma\s+solidity\s+[^;]*(?:\^|>=|\s)0?\.?(?:8|9)\.", text):
        return "compiler_08_or_later", "Compiler-aware arithmetic semantics may explain this result; inspect exact pragma and operation."
    if re.search(r"safemath|\.add\s*\(|\.sub\s*\(|\.mul\s*\(|\.div\s*\(", text):
        return "safemath_pattern", "SafeMath is present near the labeled/found code; confirm whether arithmetic is actually protected."
    if re.search(r"onlyowner|onlyadmin|onlyrole|hasrole|require\s*\([^;]*(?:owner|role|admin)", text):
        return "guarded_by_modifier_or_check", "Authorization guard appears in local context; determine whether it is effective and applies to this path."
    if re.search(r"\b(?:internal|private)\b", text):
        return "internal_or_private_function", "Function visibility/call graph may affect external reachability."
    if re.search(r"\b(?:constructor|function\s+[A-Za-z_]\w*)\b", text) and re.search(r"owner\s*=|admin\s*=", text):
        return "misnamed_constructor_or_initializer", "Possible legacy constructor/initializer issue; verify compiler version and external reachability."
    if category == "time_manipulation":
        if re.search(r"block\.timestamp|\bnow\b", text) and not re.search(r"winner|lottery|jackpot|payout|prize|\.transfer\s*\(|\.send\s*\(", text):
            return "possibly_harmless_timestamp", "Timestamp is present without obvious value/winner impact in the local window; inspect data flow."
        return "timestamp_dataflow_or_scope", "Review whether block data controls a value, winner, deadline, or only informational logic."
    if category == "unchecked_low_level_calls":
        if re.search(r"\.send\s*\(|\.call\s*(?:\{|\(|\.value)|\.delegatecall\s*\(|\.callcode\s*\(", text):
            return "low_level_call_variant_or_result_check", "Low-level call variant appears; verify assignment, checked return value, and reachable call path."
        return "call_pattern_not_in_local_window", "The annotated call may be outside the chosen source window or represented through an abstraction."
    if category == "reentrancy":
        return "external_call_state_order_or_reachability", "Inspect external-call/state-write ordering and whether the callee is attacker-controlled."
    if category == "arithmetic":
        return "arithmetic_semantics_or_dataflow", "Inspect compiler arithmetic semantics, operand control, and state impact."
    if category == "access_control":
        return "authorization_or_constructor_semantics", "Inspect role inference, tx.origin use, and initialization semantics."
    prefix = "detector_overgeneralization" if not is_false_negative else "missed_pattern_or_parser_gap"
    return prefix, "No high-confidence heuristic matched; human review required."


def analyze() -> dict:
    index = load_split_index("development")
    item_by_path = {item["path"]: item for item in index}
    evaluation = json.loads(FRAMEWORK_PATH.read_text(encoding="utf-8"))
    root_causes = Counter()
    errors = []

    for record in evaluation.get("records", []):
        item = item_by_path[record["path"]]
        source = (GT_DIR / item["path"]).read_text(encoding="utf-8")
        pragma = next((line for line in source.splitlines() if "pragma solidity" in line), "")
        matched_finding_ids = {match["finding_index"] for match in record.get("matches", [])}
        matched_gt_ids = {match["ground_truth_index"] for match in record.get("matches", [])}
        for finding_index, finding in enumerate(record.get("framework_findings", [])):
            if finding_index in matched_finding_ids:
                continue
            context = pragma + "\n" + line_context(source, int(finding.get("line_start", 1)))
            cause, explanation = infer_cause(finding.get("type", "other"), context, is_false_negative=False)
            root_causes["FP:" + cause] += 1
            errors.append({
                "contract": item["name"], "path": item["path"], "error_type": "FP",
                "category": finding.get("type"), "function": finding.get("function"),
                "line_start": finding.get("line_start"), "line_end": finding.get("line_end"),
                "suggested_root_cause": cause, "triage_note": explanation,
                "review_status": "heuristic_unreviewed", "source_context": context,
            })
        for gt_index, gt in enumerate(record.get("ground_truth", [])):
            if gt_index in matched_gt_ids:
                continue
            lines = gt.get("line_set") or gt.get("lines") or [1]
            context = pragma + "\n" + line_context(source, int(lines[0]))
            cause, explanation = infer_cause(gt["category"], context, is_false_negative=True)
            root_causes["FN:" + cause] += 1
            errors.append({
                "contract": item["name"], "path": item["path"], "error_type": "FN",
                "category": gt["category"], "ground_truth_lines": lines,
                "suggested_root_cause": cause, "triage_note": explanation,
                "review_status": "heuristic_unreviewed", "source_context": context,
            })

    return {
        "dataset": "SmartBugs locked development split",
        "contracts": len(index),
        "note": "Root causes are heuristic triage suggestions and require reviewer adjudication before paper claims.",
        "counts_by_error_and_suggested_cause": dict(sorted(root_causes.items())),
        "errors": errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH)
    args = parser.parse_args()
    result = analyze()
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "errors"}, indent=2))


if __name__ == "__main__":
    main()
