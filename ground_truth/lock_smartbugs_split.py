"""Create an immutable, source-deduplicated development/holdout split.

This utility records only split membership and source hashes. It deliberately
does not run detectors or compute metrics, so the holdout remains unopened.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GT_DIR = ROOT / "ground_truth"
INDEX_PATH = GT_DIR / "smartbugs_subset_index.json"
MANIFEST_PATH = GT_DIR / "smartbugs_split_manifest.json"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_groups(index: list[dict]) -> list[dict]:
    by_source: dict[str, dict] = {}
    for item in index:
        source = (GT_DIR / item["path"]).read_bytes()
        source_hash = sha256(source)
        group = by_source.setdefault(
            source_hash,
            {"source_sha256": source_hash, "items": [], "labels": set()},
        )
        group["items"].append(item)
        group["labels"].update(v["category"] for v in item["vulnerabilities"])
        group["labels"].update(item.get("labels", []))
    return list(by_source.values())


def stratified_holdout(groups: list[dict], ratio: float, seed: int) -> set[str]:
    all_paths = [item["path"] for group in groups for item in group["items"]]
    target_size = round(len(all_paths) * ratio)
    label_totals: Counter[str] = Counter()
    for group in groups:
        for label in group["labels"]:
            label_totals[label] += len(group["items"])

    rng = random.Random(seed)
    remaining = groups[:]
    rng.shuffle(remaining)
    selected: list[dict] = []
    selected_size = 0
    selected_labels: Counter[str] = Counter()
    target_labels = {label: count * ratio for label, count in label_totals.items()}

    # Greedily add indivisible source groups, prioritizing the scarcest-label
    # deficits and the target size while keeping exact-source duplicates apart
    # from neither split.
    while remaining:
        fitting = [g for g in remaining if selected_size + len(g["items"]) <= target_size]
        if not fitting:
            break

        def candidate_score(group: dict) -> tuple[float, float]:
            weight = len(group["items"])
            size_after = selected_size + weight
            size_penalty = abs(target_size - size_after) / max(target_size, 1)
            label_penalty = 0.0
            for label, target in target_labels.items():
                after = selected_labels[label] + (weight if label in group["labels"] else 0)
                label_penalty += abs(target - after) / max(target, 1.0)
            return label_penalty + size_penalty, -weight

        chosen = min(fitting, key=candidate_score)
        selected.append(chosen)
        selected_size += len(chosen["items"])
        for label in chosen["labels"]:
            selected_labels[label] += len(chosen["items"])
        remaining.remove(chosen)

    # If duplicate-source groups prevent an exact split size, prefer the
    # nearest achievable size without breaking group integrity.
    if selected_size != target_size:
        for group in remaining:
            if abs(target_size - (selected_size + len(group["items"]))) < abs(target_size - selected_size):
                selected.append(group)
                selected_size += len(group["items"])
                for label in group["labels"]:
                    selected_labels[label] += len(group["items"])

    return {item["path"] for group in selected for item in group["items"]}


def build_manifest(seed: int, holdout_ratio: float) -> dict:
    index_bytes = INDEX_PATH.read_bytes()
    index = json.loads(index_bytes)
    groups = make_groups(index)
    holdout_names = stratified_holdout(groups, holdout_ratio, seed)
    members = []
    for item in index:
        source = (GT_DIR / item["path"]).read_bytes()
        members.append(
            {
                "name": item["name"],
                "path": item["path"],
                "source_sha256": sha256(source),
                "split": "heldout" if item["path"] in holdout_names else "development",
            }
        )
    return {
        "manifest_version": 1,
        "locked": True,
        "seed": seed,
        "holdout_ratio": holdout_ratio,
        "source_duplicate_grouping": "sha256 exact-source groups stay together",
        "corpus_index_sha256": sha256(index_bytes),
        "contract_count": len(members),
        "development_count": sum(m["split"] == "development" for m in members),
        "heldout_count": sum(m["split"] == "heldout" for m in members),
        "members": members,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=20261220)
    parser.add_argument("--holdout-ratio", type=float, default=0.40)
    args = parser.parse_args()
    if not 0.1 <= args.holdout_ratio <= 0.5:
        parser.error("--holdout-ratio must be between 0.1 and 0.5")
    if MANIFEST_PATH.exists():
        raise SystemExit(f"Locked split already exists; refusing to overwrite: {MANIFEST_PATH}")
    manifest = build_manifest(args.seed, args.holdout_ratio)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in manifest.items() if key != "members"}, indent=2))


if __name__ == "__main__":
    main()