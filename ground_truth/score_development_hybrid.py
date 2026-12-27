"""Score the frozen majority-agreement hybrid using saved development outputs only."""

from __future__ import annotations

import json
from pathlib import Path

from agentic_vuln_detector.agreement import retain_agreement_findings
from evaluate_framework_ground_truth import CATEGORY_MAP, metrics, one_to_one_matches

GT_DIR = Path(__file__).resolve().parent
FRAMEWORK_PATH = GT_DIR / "framework_development_evaluation.json"
LLM_PATH = GT_DIR / "llm_only_development_clean.json"
OUTPUT_PATH = GT_DIR / "development_hybrid_majority_evaluation.json"


def score_findings(framework_records: list[dict], hybrid_by_path: dict[str, list[dict]]) -> tuple[dict, dict]:
    tp = fp = fn = 0
    per_category_counts: dict[str, dict[str, int]] = {}
    contract_metrics = {}
    for record in framework_records:
        path = record["path"]
        findings = hybrid_by_path[path]
        ground_truth = record["ground_truth"]
        matches, matched_findings, matched_gt = one_to_one_matches(findings, ground_truth)
        cm = {"tp": len(matches), "fp": len(findings) - len(matched_findings), "fn": len(ground_truth) - len(matched_gt)}
        contract_metrics[path] = cm
        tp += cm["tp"]
        fp += cm["fp"]
        fn += cm["fn"]
        matched_pairs = [(finding_id, gt_id) for finding_id, gt_id, _ in matches]
        categories = {entry["category"] for entry in ground_truth}
        categories |= {CATEGORY_MAP.get(item.get("type"), "other") for item in findings}
        for category in categories:
            counts = per_category_counts.setdefault(category, {"tp": 0, "fp": 0, "fn": 0})
            gt_ids = {index for index, entry in enumerate(ground_truth) if entry["category"] == category}
            finding_ids = {index for index, item in enumerate(findings) if CATEGORY_MAP.get(item.get("type"), "other") == category}
            category_tp = sum(1 for fi, gi in matched_pairs if fi in finding_ids and gi in gt_ids)
            counts["tp"] += category_tp
            counts["fp"] += len(finding_ids) - category_tp
            counts["fn"] += len(gt_ids) - category_tp
    overall = metrics(tp, fp, fn)
    per_category = {category: metrics(**counts) for category, counts in sorted(per_category_counts.items())}
    return {**overall, "predicted_alerts": tp + fp, "contract_metrics": contract_metrics}, per_category


def main() -> None:
    framework_doc = json.loads(FRAMEWORK_PATH.read_text(encoding="utf-8"))
    llm_doc = json.loads(LLM_PATH.read_text(encoding="utf-8"))
    if len(llm_doc.get("runs", [])) != 3:
        raise ValueError("The frozen agreement policy requires exactly three saved LLM runs")
    framework_records = framework_doc["records"]
    framework_by_path = {record["path"]: record for record in framework_records}
    run_records = [{record["path"]: record for record in run["records"]} for run in llm_doc["runs"]]
    if any(set(records) != set(framework_by_path) for records in run_records):
        raise ValueError("Development framework and LLM contract paths do not match")

    hybrid_by_path = {}
    llm_records_by_contract: dict[str, list[dict]] = {}
    for path, framework_record in framework_by_path.items():
        run_records_for_contract = [records[path] for records in run_records]
        llm_records_by_contract[path] = run_records_for_contract
        hybrid_by_path[path] = retain_agreement_findings(
            framework_record["framework_findings"],
            [row.get("findings", []) for row in run_records_for_contract],
            run_success=[row.get("status") == "ok" for row in run_records_for_contract],
        )

    overall, per_category = score_findings(framework_records, hybrid_by_path)
    result = {
        "dataset": "SmartBugs development split",
        "contracts": len(framework_records),
        "annotations": sum(len(row["ground_truth"]) for row in framework_records),
        "policy": "For each deterministic EviGate finding, retain only if at least 2 of 3 independent source-only LLM scans match its normalized category and source lines (overlap or <=1 line gap). One-to-one matching per run. If any contract-level LLM call fails, fail open for that contract.",
        "matching": "normalized vulnerability category; finding line intervals must overlap or be within 1 line; one-to-one greedy assignment per independent LLM run",
        "llm_source_of_predictions": LLM_PATH.name,
        "metrics": overall,
        "per_category": per_category,
        "records": [
            {
                "path": path,
                "name": framework_by_path[path]["name"],
                "llm_run_statuses": [row.get("status") for row in llm_records_by_contract[path]],
                "findings": [item if isinstance(item, dict) else item.to_dict() for item in hybrid_by_path[path]],
            }
            for path in framework_by_path
        ],
    }
    OUTPUT_PATH.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "records"}, indent=2))


if __name__ == "__main__":
    main()
