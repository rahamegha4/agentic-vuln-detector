"""Measure development repeatability across nine clean LLM invocations."""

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
OUTPUT = GT / "evigate_repeatability_development.json"


def finding_signature(finding):
    if isinstance(finding, dict):
        finding_type = finding.get("type")
        function = finding.get("function", "")
        category = CATEGORY_MAP.get(finding_type, finding.get("category", "other"))
        start = int(finding.get("line_start", finding.get("line", 0) or 0))
        end = int(finding.get("line_end", start) or start)
    else:
        category = CATEGORY_MAP.get(finding.type, "other")
        function = finding.function
        start = finding.line_start
        end = finding.line_end
    return category, str(function), start, end


def score_predictions(framework_records, predictions):
    tp = fp = fn = 0
    contract_metrics = {}
    for record in framework_records:
        path = record["path"]
        findings = predictions[path]
        ground_truth = record["ground_truth"]
        matches, matched_findings, matched_gt = one_to_one_matches(findings, ground_truth)
        ctp = len(matches)
        cfp = len(findings) - len(matched_findings)
        cfn = len(ground_truth) - len(matched_gt)
        tp += ctp
        fp += cfp
        fn += cfn
        contract_metrics[path] = {"tp": ctp, "fp": cfp, "fn": cfn}
    return metrics(tp, fp, fn), contract_metrics


def main():
    base = json.loads(BASE.read_text())
    extra = json.loads(EXTRA.read_text())
    framework = json.loads(FRAMEWORK.read_text())
    runs = list(base["runs"][:3]) + list(extra["runs"][:6])
    if len(runs) != 9:
        raise SystemExit(f"Expected 9 development invocations, found {len(runs)}")

    framework_records = framework["records"]
    framework_by_path = {record["path"]: record for record in framework_records}

    invocations = []
    predictions_by_invocation = []
    for invocation_index, run in enumerate(runs, start=1):
        records = {row["path"]: row for row in run["records"]}
        if set(records) != set(framework_by_path):
            raise SystemExit(f"Invocation {invocation_index} does not cover all development contracts")
        predictions = {path: row.get("findings", []) for path, row in records.items()}
        result, contract_metrics = score_predictions(framework_records, predictions)
        invocations.append({"invocation": invocation_index, **result, "contract_metrics": contract_metrics})
        predictions_by_invocation.append(predictions)

    exact_contract_agreement = 0
    pairwise_jaccards = []
    triple_union_jaccards = []
    per_contract_pairwise = {}
    per_contract_triple = {}

    for path in sorted(framework_by_path):
        signatures_by_invocation = [
            {finding_signature(finding) for finding in predictions[path]}
            for predictions in predictions_by_invocation
        ]
        exact_contract_agreement += int(all(signatures == signatures_by_invocation[0] for signatures in signatures_by_invocation))

        pairwise = []
        for first, second in itertools.combinations(signatures_by_invocation, 2):
            union = first | second
            pairwise.append(len(first & second) / len(union) if union else 1.0)
        per_contract_pairwise[path] = round(statistics.mean(pairwise), 6)
        pairwise_jaccards.extend(pairwise)

        for group in itertools.combinations(range(9), 3):
            sets = [signatures_by_invocation[index] for index in group]
            union = set().union(*sets)
            intersection = set.intersection(*sets)
            triple_union_jaccards.append(len(intersection) / len(union) if union else 1.0)
            per_contract_triple.setdefault(path, []).append(len(intersection) / len(union) if union else 1.0)

    pairwise_exact_agreement = sum(
        len({finding_signature(finding) for finding in predictions_a[path]} & {finding_signature(finding) for finding in predictions_b[path]}) == 0
        for _ in []
    )

    group_f1 = []
    group_hybrid_alerts = []
    group_exact_contract_agreement = []
    group_pairwise_jaccard = []
    group_triple_jaccard = []

    for group_index, group in enumerate(itertools.combinations(range(9), 3), start=1):
        group_predictions = {}
        exact_in_group = 0
        pairwise_in_group = []
        triple_in_group = []

        for path in sorted(framework_by_path):
            llm_runs = [predictions_by_invocation[index][path] for index in group]
            framework_findings = framework_by_path[path]["framework_findings"]
            retained = retain_agreement_findings(framework_findings, llm_runs, run_success=[True, True, True])
            group_predictions[path] = retained

            signatures = [{finding_signature(finding) for finding in predictions_by_invocation[index][path]} for index in group]
            exact_in_group += int(signatures[0] == signatures[1] == signatures[2])
            pairwise = []
            for first, second in itertools.combinations(signatures, 2):
                union = first | second
                pairwise.append(len(first & second) / len(union) if union else 1.0)
            pairwise_in_group.append(statistics.mean(pairwise))
            union = set().union(*signatures)
            intersection = set.intersection(*signatures)
            triple_in_group.append(len(intersection) / len(union) if union else 1.0)

        hybrid_result, _ = score_predictions(framework_records, group_predictions)
        group_f1.append(hybrid_result["f1"])
        group_hybrid_alerts.append(sum(len(items) for items in group_predictions.values()))
        group_exact_contract_agreement.append(exact_in_group / len(framework_by_path))
        group_pairwise_jaccard.append(statistics.mean(pairwise_in_group))
        group_triple_jaccard.append(statistics.mean(triple_in_group))

    def mean_sd(values):
        return {"mean": round(statistics.mean(values), 6), "sd": round(statistics.pstdev(values), 6)}

    result = {
        "experiment": "EviGate clean LLM repeatability on SmartBugs development split",
        "invocation_count": 9,
        "three_invocation_groups": 84,
        "contracts": len(framework_by_path),
        "source_artifacts": {"existing_clean_runs": str(BASE), "six_new_runs": str(EXTRA)},
        "individual_invocation_llm_f1": mean_sd([row["f1"] for row in invocations]),
        "individual_invocation_metrics": invocations,
        "exact_agreement_across_all_9_invocations": {
            "contract_count": exact_contract_agreement,
            "contract_fraction": round(exact_contract_agreement / len(framework_by_path), 6),
            "definition": "Contract finding set is identical across all nine clean invocations by normalized category, function, and line range.",
        },
        "pairwise_jaccard_across_all_9_invocations": mean_sd(pairwise_jaccards),
        "per_contract_pairwise_jaccard": per_contract_pairwise,
        "three_invocation_group_metrics": {
            "count": 84,
            "exact_contract_agreement": mean_sd(group_exact_contract_agreement),
            "pairwise_jaccard": mean_sd(group_pairwise_jaccard),
            "three_set_jaccard": mean_sd(group_triple_jaccard),
            "hybrid_consensus_f1": mean_sd(group_f1),
            "hybrid_consensus_alerts": mean_sd(group_hybrid_alerts),
        },
        "per_group": [
            {"group": list(group), "exact_contract_agreement": exact, "pairwise_jaccard": pj, "three_set_jaccard": tj, "hybrid_f1": f1, "hybrid_alerts": alerts}
            for group, exact, pj, tj, f1, alerts in zip(
                itertools.combinations(range(1, 10), 3),
                group_exact_contract_agreement,
                group_pairwise_jaccard,
                group_triple_jaccard,
                group_f1,
                group_hybrid_alerts,
            )
        ],
    }
    OUTPUT.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({key: value for key, value in result.items() if key not in ("individual_invocation_metrics", "per_contract_pairwise_jaccard", "per_group")}, indent=2))


if __name__ == "__main__":
    main()
