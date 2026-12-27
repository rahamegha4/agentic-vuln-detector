"""One-shot held-out evaluation coordinator (Step 8).

This entry point is intentionally not run during development. It creates a
permanent started marker before loading held-out labels and refuses a second
run, preventing iterative holdout tuning.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GT_DIR = ROOT / "ground_truth"
MARKER = GT_DIR / "heldout_final_evaluation_started.json"
PYTHON = Path(sys.executable)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--include-llm", action="store_true", help="Run the three-repeat LLM-only baseline on held-out data")
    parser.add_argument("--llm-runs", type=int, default=3)
    args = parser.parse_args()
    if args.include_llm and not os.environ.get("OPENAI_API_KEY"):
        raise SystemExit("OPENAI_API_KEY is required for held-out LLM-only evaluation; no marker was created and held-out labels were not accessed.")
    if MARKER.exists():
        raise SystemExit(f"Held-out evaluation has already been started; refusing rerun. No Mythril checkpoint exists for continuation. See {MARKER}")

    marker = {
        "status": "started",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "holdout_accessed": True,
        "reruns_allowed": False,
        "llm_requested": args.include_llm,
        "llm_skipped_reason": None if args.include_llm else "OPENAI_API_KEY was unavailable; the LLM-only held-out baseline was not run.",
        "commands": [],
    }
    MARKER.write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")

    commands = [
        [str(PYTHON), str(GT_DIR / "evaluate_framework_ground_truth.py"), "--split", "heldout", "--final-evaluation"],
        [str(PYTHON), str(GT_DIR / "evaluate_smartbugs_tools.py"), "--split", "heldout", "--final-evaluation", "--slither-only"],
        [str(PYTHON), str(GT_DIR / "evaluate_smartbugs_tools.py"), "--split", "heldout", "--final-evaluation", "--mythril-only"],
    ]
    if args.include_llm:
        commands.append([
            str(PYTHON), str(GT_DIR / "evaluate_llm_only.py"), "--split", "heldout",
            "--final-evaluation", "--runs", str(args.llm_runs),
        ])

    completed = []
    for command in commands:
        marker["commands"].append(command)
        MARKER.write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
        completed.append(subprocess.run(command, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT / "src")}, check=False).returncode)
        if completed[-1] != 0:
            marker.update({"status": "incomplete", "finished_at": datetime.now(timezone.utc).isoformat(), "exit_codes": completed})
            MARKER.write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
            raise SystemExit(f"A held-out evaluation component failed with exit code {completed[-1]}. Do not rerun or tune on the holdout; resolve protocol issues before considering any re-evaluation.")

    marker.update({"status": "complete", "finished_at": datetime.now(timezone.utc).isoformat(), "exit_codes": completed})
    MARKER.write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(marker, indent=2))


if __name__ == "__main__":
    main()
