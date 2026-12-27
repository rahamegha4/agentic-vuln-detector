"""Score the explicitly pre-declared second held-out LLM/hybrid evaluation."""

from __future__ import annotations

import json
import random
from collections import Counter
from pathlib import Path
from statistics import mean

from agentic_vuln_detector.agreement import (
    matched_prediction_indices,
    retain_agreement_findings,
)
from evaluate_framework_ground_truth import CATEGORY_MAP, metrics, one_to_one_matches

GT_DIR = Path(__file__).resolve().parent
LLM_PATH = GT_DIR / "llm_only_heldout_predeclared_second.json"
FRAMEWORK_PATH = GT_DIR / "framework_heldout_evaluation.json"
SLITHER_PATH = GT_DIR / "slither_cached_heldout_evaluation.json"
OUTPUT_PATH = GT_DIR / "hybrid_heldout_predeclared_second.json"


def finding_category(finding: dict) -> str:
    if "type" in finding:
        return CATEGORY_MAP.get(finding.get("type"), "other")
    return str(finding.get("category", "other"))


def finding_signature(finding: dict) -> tuple:
    return (
        finding_category(finding),
        int(finding.get("line_start", min(finding.get("lines", [0]) or [0]))),
        int(finding.get("line_end", max(finding.get("lines", [0]) or [0]))),
        str(finding.get("function", "")),
    )


def score_by_contract(framework_records: dict[str, dict], predictions: dict[str, list[dict]]) -> dict[str, dict]:
    result = {}
    for path, record in framework_records.items():
        findings = predictions.get(path, [])
        gt = record["ground_truth"]
        matches, matched_findings, matched_gt = one_to_one_matches(findings, gt)
        result[path] = {
            "tp": len(matches),
            "fp": len(findings) - len(matched_findings),
            "fn": len(gt) - len(matched_gt),
        }
    return result


def aggregate(contract_metrics: dict[str, dict], sampled_paths: list[str] | None = None) -> dict:
    paths = sampled_paths if sampled_paths is not None else list(contract_metrics)
    counts = {key: sum(contract_metrics[path][key] for path in paths) for key in ("tp", "fp", "fn")}
    return metrics(**counts)


def bootstrap_delta(left: dict[str, dict], right: dict[str, dict], seed: int, iterations: int = 5000) -> dict:
    paths = sorted(set(left) & set(right))
    rng = random.Random(seed)
    deltas = []
    for _ in range(iterations):
        sampled = [rng.choice(paths) for _ in paths]
        deltas.append(aggregate(left, sampled)["f1"] - aggregate(right, sampled)["f1"])
    deltas.sort()
    return {
        "left_minus_right_f1": round(aggregate(left)["f1"] - aggregate(right)["f1"], 4),
        "confidence_level": 0.95,
        "lower": round(deltas[int(0.025 * (iterations - 1))], 4),
        "upper": round(deltas[int(0.975 * (iterations - 1))], 4),
        "iterations": iterations,
        "seed": seed,
        "resampling_unit": "held-out contract; paired resampling",
    }


def bootstrap_f1(cm: dict[str, dict], seed: int, iterations: int = 5000) -> dict:
    paths = sorted(cm)
    rng = random.Random(seed)
    vals = []
    for _ in range(iterations):
        vals.append(aggregate(cm, [rng.choice(paths) for _ in paths])["f1"])
    vals.sort()
    return {
        "lower": round(vals[int(0.025 * (iterations - 1))], 4),
        "upper": round(vals[int(0.975 * (iterations - 1))], 4),
        "confidence_level": 0.95,
        "iterations": iterations,
        "seed": seed,
        "resampling_unit": "held-out contract",
    }


def per_category_metrics(framework_records: dict[str, dict], predictions: dict[str, list[dict]]) -> dict[str, dict]:
    counts: dict[str, dict[str, int]] = {}
    for path, record in framework_records.items():
        findings = predictions.get(path, [])
        ground_truth = record["ground_truth"]
        matches, matched_findings, matched_ground_truth = one_to_one_matches(findings, ground_truth)
        matched_pairs = [(finding_index, gt_index) for finding_index, gt_index, _ in matches]
        categories = {entry["category"] for entry in ground_truth}
        categories |= {finding_category(item) for item in findings}
        for category in categories:
            output = counts.setdefault(category, {"tp": 0, "fp": 0, "fn": 0})
            gt_ids = {index for index, item in enumerate(ground_truth) if item["category"] == category}
            finding_ids = {index for index, item in enumerate(findings) if finding_category(item) == category}
            true_positives = sum(1 for fi, gi in matched_pairs if fi in finding_ids and gi in gt_ids)
            output["tp"] += true_positives
            output["fp"] += len(finding_ids) - true_positives
            output["fn"] += len(gt_ids) - true_positives
    return {category: metrics(**values) for category, values in sorted(counts.items())}


def bootstrap_hybrid_minus_runs(
    hybrid_cm: dict[str, dict],
    llm_cms: list[dict[str, dict]],
    *,
    metric_name: str,
    seed: int,
    iterations: int = 10000,
) -> dict:
    paths = sorted(hybrid_cm)
    rng = random.Random(seed)
    differences = []
    for _ in range(iterations):
        sample = [rng.choice(paths) for _ in paths]
        hybrid_value = aggregate(hybrid_cm, sample)[metric_name]
        llm_value = mean(aggregate(cm, sample)[metric_name] for cm in llm_cms)
        differences.append(hybrid_value - llm_value)
    differences.sort()
    observed = aggregate(hybrid_cm)[metric_name] - mean(aggregate(cm)[metric_name] for cm in llm_cms)
    return {
        f"hybrid_minus_mean_llm_{metric_name}": round(observed, 4),
        "confidence_level": 0.95,
        "lower": round(differences[int(0.025 * (iterations - 1))], 4),
        "upper": round(differences[int(0.975 * (iterations - 1))], 4),
        "iterations": iterations,
        "seed": seed,
        "resampling_unit": "held-out contract; paired; LLM metric averaged over three existing runs",
    }


def main() -> None:
    llm_doc = json.loads(LLM_PATH.read_text(encoding="utf-8"))
    framework_doc = json.loads(FRAMEWORK_PATH.read_text(encoding="utf-8"))
    slither_doc = json.loads(SLITHER_PATH.read_text(encoding="utf-8"))
    framework_records = {record["path"]: record for record in framework_doc["records"]}
    if len(framework_records) != 48:
        raise ValueError(f"Expected 48 framework held-out records, got {len(framework_records)}")

    index = json.loads((GT_DIR / "smartbugs_subset_index.json").read_text(encoding="utf-8"))
    by_name: dict[str, list[str]] = {}
    for item in index:
        if item["path"] in framework_records:
            by_name.setdefault(item["name"], []).append(item["path"])
    if any(len(paths) != 1 for paths in by_name.values()):
        raise ValueError("Contract names are not unique within held-out split; map Slither cache by path before scoring.")

    slither_predictions = {path: [] for path in framework_records}
    category_to_type = {category: finding_type for finding_type, category in CATEGORY_MAP.items()}
    for raw in slither_doc["raw_records"]:
        path = by_name.get(raw["name"], [None])[0]
        if path is None:
            continue
        for finding in raw.get("findings", []):
            lines = [int(value) for value in finding.get("lines", [])]
            slither_predictions[path].append({
                "type": category_to_type.get(finding.get("category", "other"), "Other"),
                "line_start": min(lines) if lines else 0,
                "line_end": max(lines) if lines else 0,
            })
    slither_cm = score_by_contract(framework_records, slither_predictions)

    framework_predictions = {path: record["framework_findings"] for path, record in framework_records.items()}
    framework_cm = score_by_contract(framework_records, framework_predictions)
    if aggregate(framework_cm)["f1"] != framework_doc["f1"]:
        raise ValueError("Recomputed framework held-out score does not match stored aggregate.")

    run_outputs = []
    stability_sets: list[dict[str, set[tuple]]] = []
    llm_predictions_by_run: list[dict[str, list[dict]]] = []
    llm_success_by_run: list[dict[str, bool]] = []
    llm_contract_metrics_by_run: list[dict[str, dict]] = []
    llm_category_metrics_by_run: list[dict[str, dict]] = []
    for run in llm_doc["runs"]:
        llm_records = {record["path"]: record for record in run["records"]}
        llm_predictions = {path: record.get("findings", []) for path, record in llm_records.items()}
        if set(llm_predictions) != set(framework_records):
            raise ValueError(f"LLM run {run['run']} does not cover the same held-out contracts.")

        llm_cm = score_by_contract(framework_records, llm_predictions)
        llm_predictions_by_run.append(llm_predictions)
        llm_success_by_run.append({path: record.get("status") == "ok" for path, record in llm_records.items()})
        llm_contract_metrics_by_run.append(llm_cm)
        llm_category_metrics_by_run.append(per_category_metrics(framework_records, llm_predictions))
        statuses = Counter(record.get("status", "unknown") for record in llm_records.values())
        usage = [record.get("usage", {}) for record in llm_records.values()]
        elapsed = [record.get("elapsed_seconds", 0.0) for record in llm_records.values()]
        run_outputs.append({
            "run": run["run"],
            "llm_only": {
                **aggregate(llm_cm), "contract_metrics": llm_cm,
                "predicted_alerts": sum(len(items) for items in llm_predictions.values()),
                "per_category": llm_category_metrics_by_run[-1],
                "bootstrap_95ci": bootstrap_f1(llm_cm, 20261223 + run["run"]),
                "paired_f1_difference_vs_evigate": bootstrap_delta(llm_cm, framework_cm, 20265223 + run["run"]),
                "paired_f1_difference_vs_slither": bootstrap_delta(llm_cm, slither_cm, 20266223 + run["run"]),
            },
            "calls": {
                "total": len(llm_records), "status_counts": dict(statuses),
                "success_coverage": round(statuses.get("ok", 0) / len(llm_records), 4),
                "mean_runtime_seconds_per_contract": round(sum(elapsed) / len(elapsed), 3),
                "total_runtime_seconds": round(sum(elapsed), 3),
                "prompt_tokens": sum(item.get("prompt_tokens", 0) for item in usage),
                "completion_tokens": sum(item.get("completion_tokens", 0) for item in usage),
                "total_tokens": sum(item.get("total_tokens", 0) for item in usage),
                "mean_total_tokens_per_contract": round(sum(item.get("total_tokens", 0) for item in usage) / len(usage), 2),
                "estimated_cost_usd_from_recorded_usage": round(
                    (sum(item.get("prompt_tokens", 0) for item in usage) * 2.00
                     + sum(item.get("completion_tokens", 0) for item in usage) * 10.00)
                    / 1_000_000,
                    6,
                ),
                "pricing_basis": "Standard text rates: $2.00/1M input tokens and $10.00/1M output tokens for gpt-6.1-sol; public pricing captured 2026-12-23.",
                "cost_note": "Estimate uses recorded response usage. Malformed/retried responses may undercount billable tokens because intermediate attempt usage is not accumulated by the evaluator.",
            },
        })
        stability_sets.append({path: {finding_signature(f) for f in llm_predictions[path]} for path in llm_predictions})

    hybrid_predictions = {
        path: retain_agreement_findings(
            framework_predictions[path],
            [run_predictions[path] for run_predictions in llm_predictions_by_run],
            run_success=[run_status[path] for run_status in llm_success_by_run],
        )
        for path in framework_records
    }
    hybrid_cm = score_by_contract(framework_records, hybrid_predictions)
    hybrid_categories = per_category_metrics(framework_records, hybrid_predictions)
    llm_f1s = [aggregate(cm)["f1"] for cm in llm_contract_metrics_by_run]
    llm_precisions = [aggregate(cm)["precision"] for cm in llm_contract_metrics_by_run]
    llm_category_mean = {}
    categories = sorted({category for run_categories in llm_category_metrics_by_run for category in run_categories})
    for category in categories:
        category_runs = [row[category] for row in llm_category_metrics_by_run if category in row]
        counts = {key: round(mean(row[key] for row in category_runs), 4) for key in ("precision", "recall", "f1")}
        counts["tp_mean"] = round(mean(row["tp"] for row in category_runs), 2)
        counts["fp_mean"] = round(mean(row["fp"] for row in category_runs), 2)
        counts["fn_mean"] = round(mean(row["fn"] for row in category_runs), 2)
        llm_category_mean[category] = counts

    hybrid_alert_count = sum(len(items) for items in hybrid_predictions.values())
    mean_llm_alert_count = mean(
        sum(len(items) for items in run_predictions.values())
        for run_predictions in llm_predictions_by_run
    )
    paired_hybrid_differences = {
        metric_name: bootstrap_hybrid_minus_runs(
            hybrid_cm,
            llm_contract_metrics_by_run,
            metric_name=metric_name,
            seed=20267231 if metric_name == "f1" else 20267232,
        )
        for metric_name in ("f1", "precision")
    }

    def stability_summary(sets: list[dict[str, set[tuple]]]) -> dict:
        pairs = []
        for left_index in range(len(sets)):
            for right_index in range(left_index + 1, len(sets)):
                identical = sum(sets[left_index][path] == sets[right_index][path] for path in framework_records)
                pairs.append({"runs": [left_index + 1, right_index + 1], "identical_contracts": identical, "contracts": len(framework_records), "fraction": round(identical / len(framework_records), 4)})
        return {
            "pairwise_exact_contract_agreement": pairs,
            "mean_pairwise_fraction": round(sum(row["fraction"] for row in pairs) / len(pairs), 4) if pairs else None,
        }

    result = {
        "dataset": "SmartBugs heldout split",
        "evaluation_disclosure": "Second pre-declared held-out analysis, distinct from the original held-out evaluation marker.",
        "frozen_hybrid_configuration": "hybrid_frozen_config.json",
        "contracts": len(framework_records),
        "matching": "normalized vulnerability category + source-line distance <= 1; one-to-one matching",
        "llm_settings": {
            "prompt_cleaning": "comments stripped; Solidity source only, no contract name or filesystem path",
            "timeout_seconds": 60,
            "retries_after_first_attempt": 2,
            "temperature": llm_doc.get("temperature"),
            "model": llm_doc.get("model"),
            "api_model_id": "gpt-6.1-sol",
            "api_model_inventory_created_at": "2026-09-27T23:47:54Z",
            "api_model_inventory_owner": "system",
            "version_note": "The provider model inventory returns the alias ID gpt-6.1-sol and created timestamp; it exposes no dated snapshot/version suffix.",
            "pricing_source": "https://developers.openai.com/api/docs/pricing/",
        },
        "baselines": {
            "evigate_framework": {**aggregate(framework_cm), "bootstrap_95ci": framework_doc["bootstrap_confidence_intervals"].get("f1")},
            "slither_cached": {**aggregate(slither_cm), "bootstrap_95ci": slither_doc["bootstrap_confidence_intervals"].get("f1"), "provenance": slither_doc.get("provenance")},
        },
        "llm_only_summary": {
            "run_count": len(run_outputs),
            "mean_precision": round(mean(llm_precisions), 4),
            "mean_recall": round(mean(aggregate(cm)["recall"] for cm in llm_contract_metrics_by_run), 4),
            "mean_f1": round(mean(llm_f1s), 4),
            "predicted_alerts_per_run": [sum(len(items) for items in run_predictions.values()) for run_predictions in llm_predictions_by_run],
            "mean_predicted_alerts": round(mean_llm_alert_count, 2),
            "per_category_mean_run_metrics": llm_category_mean,
            "total_prompt_tokens": sum(row["calls"]["prompt_tokens"] for row in run_outputs),
            "total_completion_tokens": sum(row["calls"]["completion_tokens"] for row in run_outputs),
            "total_tokens": sum(row["calls"]["total_tokens"] for row in run_outputs),
            "mean_total_tokens_per_contract_run": round(sum(row["calls"]["total_tokens"] for row in run_outputs) / (48 * len(run_outputs)), 2),
            "estimated_total_cost_usd_from_recorded_usage": round(sum(row["calls"]["estimated_cost_usd_from_recorded_usage"] for row in run_outputs), 6),
            "estimated_cost_usd_per_contract_run": round(sum(row["calls"]["estimated_cost_usd_from_recorded_usage"] for row in run_outputs) / (48 * len(run_outputs)), 6),
        },
        "agreement_hybrid": {
            **aggregate(hybrid_cm),
            "contract_metrics": hybrid_cm,
            "predicted_alerts": hybrid_alert_count,
            "per_category": hybrid_categories,
            "bootstrap_95ci": bootstrap_f1(hybrid_cm, 20267230, iterations=10000),
            "paired_difference_vs_mean_llm": paired_hybrid_differences,
            "bootstrap_difference_vs_evigate": bootstrap_delta(hybrid_cm, framework_cm, 20267233),
            "bootstrap_difference_vs_slither": bootstrap_delta(hybrid_cm, slither_cm, 20267234),
            "failure_policy": "If any of the three contract-level LLM calls fails, fail open for that contract and retain all EviGate findings there.",
        },
        "runs": run_outputs,
        "llm_run_to_run_stability": {
            "definition": "fraction of contracts with identical unordered finding tuples (category, line_start, line_end, function) for each pair of runs",
            **stability_summary(stability_sets),
        },
        "agreement_hybrid_repeat_stability": "Not estimated: this frozen hybrid produces one consensus output from the three saved detector runs; no second independent three-run consensus group was collected.",
    }
    OUTPUT_PATH.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "runs"}, indent=2))


if __name__ == "__main__":
    main()
