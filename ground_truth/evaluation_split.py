"""Locked SmartBugs split loading with held-out access protection."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GT_DIR = ROOT / "ground_truth"
INDEX_PATH = GT_DIR / "smartbugs_subset_index.json"
MANIFEST_PATH = GT_DIR / "smartbugs_split_manifest.json"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_split_index(split: str = "development", *, final_evaluation: bool = False) -> list[dict]:
    if split not in {"development", "heldout", "all"}:
        raise ValueError(f"Unsupported split: {split}")
    if split in {"heldout", "all"} and not final_evaluation:
        raise PermissionError("Held-out labels are locked until the one-time final evaluation (Step 8).")

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if not manifest.get("locked"):
        raise RuntimeError("The SmartBugs split manifest is not locked.")
    index_bytes = INDEX_PATH.read_bytes()
    if _sha256(index_bytes) != manifest["corpus_index_sha256"]:
        raise RuntimeError("SmartBugs index changed after split lock; refusing evaluation.")

    index = json.loads(index_bytes)
    membership = {item["path"]: item for item in manifest["members"]}
    if set(membership) != {item["path"] for item in index}:
        raise RuntimeError("Split manifest membership does not match the corpus index.")

    selected = []
    for item in index:
        member = membership[item["path"]]
        if member["name"] != item["name"]:
            raise RuntimeError(f"Split manifest name mismatch for {item['path']}.")
        if split == "all" or member["split"] == split:
            source_path = GT_DIR / item["path"]
            if _sha256(source_path.read_bytes()) != member["source_sha256"]:
                raise RuntimeError(f"Source changed after split lock: {item['name']}.")
            selected.append(item)
    return selected