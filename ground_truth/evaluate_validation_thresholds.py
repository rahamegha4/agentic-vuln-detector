"""Sweep validator confidence thresholds on development data only.

Outputs JSON and a self-contained SVG precision-recall plot. The held-out split
is inaccessible by design through this script.
"""

from __future__ import annotations

import json
from pathlib import Path

from evaluation_split import GT_DIR, load_split_index
from evaluate_framework_ground_truth import (
    CATEGORY_MAP,
    deduplicate_findings,
    enrich_ground_truth_entries,
    metrics,
    one_to_one_matches,
)
from agentic_vuln_detector.detectors import detect_contract_vulnerabilities
from agentic_vuln_detector.parser import parse_contract
from agentic_vuln_detector.agent import CATEGORY_NAMES, validate_findings

OUTPUT_JSON = GT_DIR / "development_validation_thresholds.json"
OUTPUT_SVG = GT_DIR / "development_precision_recall.svg"
THRESHOLDS = [round(x / 100, 2) for x in range(50, 96, 5)]


def evaluate_at(index: list[dict], raw_by_path: dict[str, list], thresholds: dict[str, float]) -> dict:
    tp = fp = fn = 0
    per_category = {}
    per_contract = []
    for item in index:
        source = (GT_DIR / item["path"]).read_text(encoding="utf-8")
        findings = validate_findings(raw_by_path[item["path"]], source, thresholds)
        unique = []
        seen = set()
        for finding in findings:
            key = (finding.type, finding.function, finding.line_start, finding.line_end)
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        findings = unique
        gt = enrich_ground_truth_entries(source, item["vulnerabilities"])
        serializable_findings = [finding.to_dict() for finding in findings]
        matches, matched_findings, matched_gt = one_to_one_matches(serializable_findings, gt)
        ctp, cfp, cfn = len(matches), len(serializable_findings) - len(matched_findings), len(gt) - len(matched_gt)
        tp += ctp
        fp += cfp
        fn += cfn
        per_contract.append({"path": item["path"], "tp": ctp, "fp": cfp, "fn": cfn})

        matched_category = {}
        for finding_id, gt_id, _ in matches:
            category = gt[gt_id]["category"]
            matched_category.setdefault(category, {"tp": 0, "fp": 0, "fn": 0})["tp"] += 1
        for finding_id, finding in enumerate(serializable_findings):
            if finding_id not in matched_findings:
                category = CATEGORY_MAP.get(finding.get("type"), "other")
                matched_category.setdefault(category, {"tp": 0, "fp": 0, "fn": 0})["fp"] += 1
        for gt_id, entry in enumerate(gt):
            if gt_id not in matched_gt:
                matched_category.setdefault(entry["category"], {"tp": 0, "fp": 0, "fn": 0})["fn"] += 1
        for category, counts in matched_category.items():
            target = per_category.setdefault(category, {"tp": 0, "fp": 0, "fn": 0})
            for key, value in counts.items():
                target[key] += value

    return {
        "thresholds": thresholds,
        **metrics(tp, fp, fn),
        "per_category": {key: metrics(**counts) for key, counts in sorted(per_category.items())},
        "contract_metrics": per_contract,
    }


def svg_plot(points: list[dict]) -> str:
    width, height, margin = 700, 500, 60
    plot_w, plot_h = width - 2 * margin, height - 2 * margin
    coords = []
    for point in points:
        x = margin + point["recall"] * plot_w
        y = margin + (1 - point["precision"]) * plot_h
        coords.append((x, y, point["label"]))
    polyline = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in coords)
    circles = "".join(
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="#2563eb"><title>{label}: P={point["precision"]:.3f}, R={point["recall"]:.3f}</title></circle>'
        for (x, y, label), point in zip(coords, points)
    )
    labels = "".join(f'<text x="{x + 7:.1f}" y="{y - 7:.1f}" font-size="11">{label}</text>' for x, y, label in coords)
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<rect width="100%" height="100%" fill="white"/><text x="{width/2}" y="25" text-anchor="middle" font-size="16">Development Precision–Recall vs. Confidence Threshold</text>
<line x1="{margin}" y1="{margin}" x2="{margin}" y2="{height-margin}" stroke="#111"/><line x1="{margin}" y1="{height-margin}" x2="{width-margin}" y2="{height-margin}" stroke="#111"/>
<polyline points="{polyline}" fill="none" stroke="#2563eb" stroke-width="2"/>{circles}{labels}
<text x="{width/2}" y="{height-10}" text-anchor="middle" font-size="13">Recall</text><text x="15" y="{height/2}" transform="rotate(-90 15 {height/2})" text-anchor="middle" font-size="13">Precision</text>
</svg>'''


def main() -> None:
    index = load_split_index("development")
    raw_by_path = {}
    baseline_findings = []
    for item in index:
        source = (GT_DIR / item["path"]).read_text(encoding="utf-8")
        raw = []
        seen = set()
        for finding in detect_contract_vulnerabilities(parse_contract(source)):
            key = (finding.type, finding.function, finding.line_start, finding.line_end)
            if key not in seen:
                seen.add(key)
                raw.append(finding)
        raw_by_path[item["path"]] = raw
        baseline_findings.extend(raw)

    baseline = evaluate_at(index, raw_by_path, {category: 0.0 for category in CATEGORY_NAMES.values()})
    uniform = []
    for threshold in THRESHOLDS:
        point = evaluate_at(index, raw_by_path, {category: threshold for category in CATEGORY_NAMES.values()})
        point["label"] = f"t={threshold:.2f}"
        point["false_positive_reduction"] = round((baseline["fp"] - point["fp"]) / baseline["fp"], 4) if baseline["fp"] else 0.0
        point["true_positive_loss"] = baseline["tp"] - point["tp"]
        uniform.append(point)

    per_category = {}
    for category in CATEGORY_NAMES.values():
        sweep = []
        for threshold in THRESHOLDS:
            config = {name: 0.0 for name in CATEGORY_NAMES.values()}
            config[category] = threshold
            point = evaluate_at(index, raw_by_path, config)
            sweep.append({"threshold": threshold, **point["per_category"].get(category, metrics(0, 0, 0))})
        per_category[category] = sweep

    # Dynamic programming over category-specific threshold choices finds the
    # minimum-FP operating point under the requested TP-loss budget.
    baseline_tp = baseline["tp"]
    baseline_fp = baseline["fp"]
    states = {0: (0, {})}
    for category, sweep in per_category.items():
        next_states = {}
        for accumulated_tp, (accumulated_fp, choices) in states.items():
            for point in sweep:
                total_tp = accumulated_tp + point["tp"]
                total_fp = accumulated_fp + point["fp"]
                current = next_states.get(total_tp)
                if current is None or total_fp < current[0]:
                    next_states[total_tp] = (total_fp, {**choices, category: point["threshold"]})
        states = next_states
    candidates = []
    for total_tp, (total_fp, choices) in states.items():
        if total_tp >= baseline_tp - 3:
            candidates.append((total_fp, total_tp, choices))
    best = min(candidates, default=None)
    joint = None
    if best:
        best_fp, best_tp, best_thresholds = best
        total_gt = baseline["tp"] + baseline["fn"]
        joint = {
            "thresholds": best_thresholds,
            "tp": best_tp,
            "fp": best_fp,
            "fn": total_gt - best_tp,
            "precision": round(best_tp / (best_tp + best_fp), 4) if best_tp + best_fp else 0.0,
            "recall": round(best_tp / total_gt, 4) if total_gt else 0.0,
            "f1": round(2 * best_tp / (2 * best_tp + best_fp + total_gt - best_tp), 4) if (2 * best_tp + best_fp + total_gt - best_tp) else 0.0,
            "false_positive_reduction": round((baseline_fp - best_fp) / baseline_fp, 4) if baseline_fp else 0.0,
            "true_positive_loss": baseline_tp - best_tp,
            "target_20_percent_fp_reduction_met": best_fp <= baseline_fp * 0.8,
            "target_tp_loss_at_most_3_met": baseline_tp - best_tp <= 3,
        }

    result = {
        "dataset": "locked SmartBugs development split",
        "contracts": len(index),
        "thresholds": THRESHOLDS,
        "baseline_unfiltered": {key: baseline[key] for key in ("tp", "fp", "fn", "precision", "recall", "f1")},
        "uniform_threshold_sweep": [{key: value for key, value in point.items() if key != "contract_metrics" and key != "per_category"} for point in uniform],
        "per_category_sweeps": per_category,
        "best_joint_thresholds_under_tp_loss_le_3": joint,
        "note": "Confidence sweeps were evaluated on development data only. Held-out labels were not loaded.",
    }
    OUTPUT_JSON.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    OUTPUT_SVG.write_text(svg_plot(uniform), encoding="utf-8")
    print(json.dumps({"baseline": result["baseline_unfiltered"], "threshold_sweep": result["uniform_threshold_sweep"], "outputs": [str(OUTPUT_JSON), str(OUTPUT_SVG)]}, indent=2))


if __name__ == "__main__":
    main()
