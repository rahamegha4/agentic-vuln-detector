"""Rescore all 84 three-run EviGate groups from saved 9-run LLM results.

This uses the same agreement.py implementation as the runtime and no LLM calls.
"""

from __future__ import annotations

import itertools
import json
import statistics
from pathlib import Path

from agentic_vuln_detector.agreement import retain_agreement_findings
from evaluate_framework_ground_truth import CATEGORY_MAP, metrics, one_to_one_matches

ROOT = Path(__file__).resolve().parents[1]
GT = ROOT / "ground_truth"
BASE = GT / "llm_only_development_clean.json"
EXTRA = GT / "llm_only_development_repeat6.json"
FRAMEWORK = GT / "framework_development_evaluation.json"
OUTPUT = GT / "evigate_repeatability_exact.json"


def finding_signature(finding):
    if isinstance(finding, dict):
        category = CATEGORY_MAP.get(finding.get("type"), finding.get("category", "other"))
        function = finding.get("function", "")
        start = int(finding.get("line_start", finding.get("line", 0) or 0))
        end = int(finding.get("line_end", start) or start)
    else:
        category = CATEGORY_MAP.get(finding.type, "other")
        function = finding.function
        start = finding.line_start
        end = finding.line_end
    return category, str(function), start, end


def mean_sd(values):
    values = list(values)
    return {
        "mean": round(statistics.mean(values), 6),
        "sd": round(statistics.pstdev(values), 6),
        "min": round(min(values), 6),
        "max": round(max(values), 6),
    }


def score_predictions(framework_records, predictions):
    tp = fp = fn = 0
    for record in framework_records:
        findings = predictions[record["path"]]
        ground_truth = record["ground_truth"]
        matches, matched_findings, matched_gt = one_to_one_matches(findings, ground_truth)
        tp += len(matches)
        fp += len(findings) - len(matched_findings)
        fn += len(ground_truth) - len(matched_gt)
    return metrics(tp, fp, fn)


def exact_finding_agreement(invocation_predictions):
    sets = [
        {(path, *finding_signature(finding)) for path, findings in predictions.items() for finding in findings}
        for predictions in invocation_predictions
    ]
    union = set().union(*sets)
    if not union:
        return {"findings_in_all": 0, "findings_in_any": 0, "fraction": 1.0}
    intersection = set.intersection(*sets)
    return {
        "findings_in_all": len(intersection),
        "findings_in_any": len(union),
        "fraction": round(len(intersection) / len(union), 6),
    }


def main():
    base = json.loads(BASE.read_text())
    extra = json.loads(EXTRA.read_text())
    framework = json.loads(FRAMEWORK.read_text())
    runs = list(base["runs"][:3]) + list(extra["runs"][:6])
    if len(runs) != 9:
        raise SystemExit(f"Expected 9 invocations, found {len(runs)}")

    framework_records = framework["records"]
    framework_by_path = {record["path"]: record for record in framework_records}

    llm_predictions = []
    llm_statuses = []
    llm_metrics = []
    for run in runs:
        records = {row["path"]: row for row in run["records"]}
        if set(records) != set(framework_by_path):
            raise SystemExit("Saved invocation does not cover all development contracts")
        predictions = {path: row.get("findings", []) for path, row in records.items()}
        statuses = {path: row.get("status") == "ok" for path, row in records.items()}
        llm_predictions.append(predictions)
        llm_statuses.append(statuses)
        llm_metrics.append(score_predictions(framework_records, predictions))

    finding_agreement_all9 = exact_finding_agreement(llm_predictions)

    nonoverlapping = {}
    for label, indices in (("runs_1_3", (0, 1, 2)), ("runs_4_6", (3, 4, 5)), ("runs_7_9", (6, 7, 8))):
        llm_sets = [llm_predictions[index] for index in indices]
        agreement = exact_finding_agreement(llm_sets)

        consensus_predictions = {}
        retained_signatures = []
        group_metrics = []
        for path in sorted(framework_by_path):
            three_runs = [run_predictions[path] for run_predictions in llm_sets]
            success = [llm_statuses[index][path] for index in indices]
            retained = retain_agreement_findings(framework_by_path[path]["framework_findings"], three_runs, run_success=success)
            consensus_predictions[path] = retained
            retained_signatures.extend(finding_signature(finding) for finding in retained)
        consensus_metric = score_predictions(framework_records, consensus_predictions)

        nonoverlapping[label] = {
            "invocations": [index + 1 for index in indices],
            "llm_finding_agreement": agreement,
            "llm_invocation_metrics": [llm_metrics[index] for index in indices],
            "evigate_consensus": consensus_metric,
            "evigate_alerts": len(retained_signatures),
        }

    groups = []
    all_group_f1 = []
    all_group_precision = []
    all_group_alerts = []
    candidate_keep_counts = {}

    group_123 = None
    for group in itertools.combinations(range(9), 3):
        consensus_predictions = {}
        for path in sorted(framework_by_path):
            three_runs = [llm_predictions[index][path] for index in group]
            success = [llm_statuses[index][path] for index in group]
            retained = retain_agreement_findings(framework_by_path[path]["framework_findings"], three_runs, run_success=success)
            consensus_predictions[path] = retained
            for finding in framework_by_path[path]["framework_findings"]:
                signature = (path, finding_signature(finding))
                retained_signatures = {finding_signature(item) for item in retained}
                candidate_keep_counts[signature] = candidate_keep_counts.get(signature, 0) + (1 if finding_signature(finding) in retained_signatures else 0)

        metric = score_predictions(framework_records, consensus_predictions)
        alerts = sum(len(findings) for findings in consensus_predictions.values())
        all_group_f1.append(metric["f1"])
        all_group_precision.append(metric["precision"])
        all_group_alerts.append(alerts)
        row = {"group": list(index + 1 for index in group), "f1": metric["f1"], "precision": metric["precision"], "alerts": alerts, "tp": metric["tp"], "fp": metric["fp"], "fn": metric["fn"]}
        groups.append(row)
        if tuple(group) == (0, 1, 2):
            group_123 = row

    if group_123 != {"group": [1, 2, 3], "f1": 0.5767, "precision": 0.7121, "alerts": 66, "tp": 47, "fp": 19, "fn": 50}:
        raise SystemExit(f"Parity check failed for group (1,2,3): {group_123}")

    deterministic_candidate_count = sum(len(record["framework_findings"]) for record in framework_records)
    candidate_keep_signature_count = len(candidate_keep_counts)
    sometimes_kept_dropped = sum(0 < count < 84 for count in candidate_keep_counts.values())

    result = {
        "experiment": "Saved-output EviGate repeatability",
        "protocol": {
            "invocations": 9,
            "three_invocation_groups": 84,
            "contracts": len(framework_records),
            "finding_identity": "normalized category, function name, 1-based line_start and line_end",
            "evigate_rule": "EviGate finding kept when matched by at least 2 of 3 independent source-only LLM runs; category match; line overlap or <=1 line gap; one-to-one per invocation; failure in a contract-level call fails open.",
        },
        "group_123_parity": group_123,
        "llm_finding_agreement_all9": finding_agreement_all9,
        "nonoverlapping_three_invocation_groups": nonoverlapping,
        "all_84_groups": {
            "count": 84,
            "f1": mean_sd(all_group_f1),
            "precision": mean_sd(all_group_precision),
            "alerts": mean_sd(all_group_alerts),
            "min_max": {"f1": [min(all_group_f1), max(all_group_f1)], "precision": [min(all_group_precision), max(all_group_precision)], "alerts": [min(all_group_alerts), max(all_group_alerts)]},
        },
        "finding_stability_across_all_84_groups": {
            "deterministic_candidate_signatures": candidate_keep_signature_count,
            "sometimes_kept_and_dropped": sometimes_kept_dropped,
            "always_kept": sum(count == 84 for count in candidate_keep_counts.values()),
            "always_dropped": sum(count == 0 for count in candidate_keep_counts.values()),
            "deterministic_candidate_instances": deterministic_candidate_count,
        },
        "individual_llm_runs": [{"invocation": index + 1, **llm_metrics[index]} for index in range(9)],
        "per_group": groups,
    }
    OUTPUT.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
