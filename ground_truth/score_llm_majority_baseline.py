"""Post-hoc baseline: 2-of-3 majority vote over the saved LLM-only runs.

Place in ground_truth/ and run from the repository root:
    PYTHONPATH=src:ground_truth python ground_truth/score_llm_majority_baseline.py
Uses saved outputs only; makes no API calls. A failed call contributes no votes.
"""
import json
import random
from pathlib import Path

from agentic_vuln_detector.agreement import matched_prediction_indices, retain_agreement_findings
from evaluate_framework_ground_truth import one_to_one_matches

GT = Path(__file__).resolve().parent
ITERATIONS, SEED = 10000, 20261228


def load(name):
    return json.loads((GT / name).read_text(encoding="utf-8"))


def majority(runs):
    """Cluster findings across runs (same category, line gap <= 1, one-to-one per run)."""
    clusters = []
    for findings in runs:
        left, right = matched_prediction_indices([c[0] for c in clusters], findings)
        for i in left:
            clusters[i][1] += 1
        clusters += [[f, 1] for j, f in enumerate(findings) if j not in right]
    return [f for f, votes in clusters if votes >= 2]


def score(gt, predictions):
    out = {}
    for path, labels in gt.items():
        matches, used, found = one_to_one_matches(predictions[path], labels)
        out[path] = (len(matches), len(predictions[path]) - len(used), len(labels) - len(found))
    return out


def aggregate(cm, paths=None):
    paths = paths or sorted(cm)
    tp, fp, fn = (sum(cm[p][k] for p in paths) for k in range(3))
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r,
            "f1": 2 * p * r / (p + r) if p + r else 0.0}


def interval(values):
    values = sorted(values)
    n = len(values) - 1
    return [round(values[int(0.025 * n)], 3), round(values[int(0.975 * n)], 3)]


def main():
    framework = {r["path"]: r for r in load("framework_heldout_evaluation.json")["records"]}
    runs = [{r["path"]: r for r in run["records"]}
            for run in load("llm_only_heldout_predeclared_second.json")["runs"]]
    gt = {p: r["ground_truth"] for p, r in framework.items()}
    votes = {p: [run[p].get("findings", []) if run[p]["status"] == "ok" else [] for run in runs] for p in gt}
    hybrid = score(gt, {p: retain_agreement_findings(
        framework[p]["framework_findings"], votes[p],
        run_success=[run[p]["status"] == "ok" for run in runs]) for p in gt})
    vote = score(gt, {p: majority(votes[p]) for p in gt})
    rng, paths = random.Random(SEED), sorted(gt)
    samples = [[rng.choice(paths) for _ in paths] for _ in range(ITERATIONS)]
    a, b = [aggregate(hybrid, s) for s in samples], [aggregate(vote, s) for s in samples]
    print("EviGate         ", aggregate(hybrid))
    print("LLM-only 2-of-3 ", aggregate(vote), "F1 CI", interval([x["f1"] for x in b]))
    for m in ("f1", "precision", "recall"):
        print("EviGate - vote", m, round(aggregate(hybrid)[m] - aggregate(vote)[m], 3),
              interval([x[m] - y[m] for x, y in zip(a, b)]))


if __name__ == "__main__":
    main()
