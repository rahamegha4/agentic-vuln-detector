"""Prepare blinded two-rater explanation review cases from development findings."""

from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from evaluation_split import GT_DIR, load_split_index
from agentic_vuln_detector.config import get_llm_config
from agentic_vuln_detector.reasoning import LLMReasoner

DEFAULT_OUTPUT = GT_DIR / "development_explanation_review.json"


def atomic_write_json(path: Path, payload: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample-size", type=int, default=40)
    parser.add_argument("--seed", type=int, default=20261220)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--blind", action="store_true", help="Write randomized A/B explanation labels and a separate private answer key")
    parser.add_argument("--answer-key", type=Path, default=None, help="Private answer-key path (never share with raters)")
    parser.add_argument("--resume", action="store_true", help="Resume missing explanations in an existing packet with the same sample and model settings")
    parser.add_argument("--allow-fallback-only", action="store_true", help="Create fallback cases when no LLM key is configured; LLM rating fields remain blank")
    parser.add_argument("--retries", type=int, default=2, help="Retries after failed LLM explanation calls")
    parser.add_argument("--refresh-llm", action="store_true", help="Regenerate LLM text for every case while preserving the sample and blinded A/B mapping")
    args = parser.parse_args()
    if not 30 <= args.sample_size <= 50:
        parser.error("--sample-size must be between 30 and 50")
    if args.retries < 0:
        parser.error("--retries must be zero or greater")

    index = load_split_index("development")
    evaluation = json.loads((GT_DIR / "framework_development_evaluation.json").read_text(encoding="utf-8"))
    source_by_path = {item["path"]: item for item in index}
    candidates = []
    for record in evaluation.get("records", []):
        if record["path"] not in source_by_path:
            continue
        for finding in record.get("framework_findings", []):
            candidates.append({"path": record["path"], "contract": record["name"], "finding": finding})
    rng = random.Random(args.seed)
    rng.shuffle(candidates)
    sample = candidates[:min(args.sample_size, len(candidates))]

    config = get_llm_config()
    if not config.api_key and not args.allow_fallback_only:
        raise SystemExit("OPENAI_API_KEY is required to generate LLM explanations; use --allow-fallback-only only for fallback-only pilot reviews.")
    reasoner = LLMReasoner()
    reasoner.timeout = max(reasoner.timeout, 60)
    cases = []
    answer_key = {}
    previous = None
    if args.resume and args.output.exists():
        previous = json.loads(args.output.read_text(encoding="utf-8"))
        if (
            previous.get("sampling_seed") != args.seed
            or previous.get("sample_size") != len(sample)
            or previous.get("llm_model") not in (None, config.model if config.api_key else None)
        ):
            raise SystemExit("Cannot resume: sample seed/size/model differ from the existing review packet.")
        cases = previous.get("cases", [])
        if previous.get("blinded_a_b") != args.blind:
            raise SystemExit("Cannot resume: blinded mode differs from the existing review packet.")
        key_path = args.answer_key or args.output.with_name(args.output.stem + "_answer_key.json")
        if args.blind and key_path.exists():
            answer_key = json.loads(key_path.read_text(encoding="utf-8")).get("answer_key", {})
    elif args.blind:
        key_path = args.answer_key or args.output.with_name(args.output.stem + "_answer_key.json")
        if key_path.exists():
            answer_key = json.loads(key_path.read_text(encoding="utf-8")).get("answer_key", {})

    existing_by_id = {case["case_id"]: case for case in cases}
    for position, candidate in enumerate(sample, start=1):
        case_id = f"E{position:03d}"
        previous_case = existing_by_id.get(case_id, {})
        already_complete = (
            previous_case.get("llm_generation_status") == "success"
            and (bool(previous_case.get("explanation_a")) and bool(previous_case.get("explanation_b")) if args.blind else bool(previous_case.get("llm_explanation")))
        )
        if case_id in existing_by_id and (already_complete or not config.api_key) and not args.refresh_llm:
            continue
        finding = candidate["finding"]
        prompt_item = {key: finding.get(key) for key in ("type", "severity", "function", "evidence", "line_start", "line_end")}
        llm_explanation = None
        attempts = 0
        if config.api_key:
            for attempt_index in range(args.retries + 1):
                attempts = attempt_index + 1
                try:
                    generated = reasoner.generate_reasoning(prompt_item)
                    if not reasoner.last_used_fallback:
                        llm_explanation = generated
                        break
                except (TimeoutError, OSError, ValueError, TypeError):
                    pass
                if attempt_index < args.retries:
                    time.sleep(2 ** attempt_index)
        fallback_explanation = reasoner._fallback_reasoning(prompt_item)
        case = {
            "case_id": case_id,
            "contract": candidate["contract"],
            "source_path": candidate["path"],
            "category": finding.get("type"),
            "function": finding.get("function"),
            "line_start": finding.get("line_start"),
            "line_end": finding.get("line_end"),
            "evidence": finding.get("evidence", []),
            "source_snippet": "\n".join((GT_DIR / candidate["path"]).read_text(encoding="utf-8").splitlines()[max(0, int(finding.get("line_start", 1)) - 4):int(finding.get("line_end", 1)) + 3]),
            "llm_explanation": llm_explanation,
            "llm_generation_status": "success" if llm_explanation else "failed_after_retries" if config.api_key else "not_configured",
            "llm_attempts": attempts,
            "fallback_explanation": fallback_explanation,
            "rater_1": {"llm": None, "fallback": None},
            "rater_2": {"llm": None, "fallback": None},
        }
        if args.blind:
            key_row = answer_key.get(case["case_id"])
            llm_position = next((slot.upper() for slot, label in (key_row or {}).items() if label == "llm"), None)
            if llm_position is None:
                llm_position = rng.choice(("A", "B"))
            case["explanation_a"] = llm_explanation if llm_position == "A" else fallback_explanation
            case["explanation_b"] = llm_explanation if llm_position == "B" else fallback_explanation
            case["rater_1"] = {"a": None, "b": None}
            case["rater_2"] = {"a": None, "b": None}
            case.pop("llm_explanation")
            case.pop("fallback_explanation")
            answer_key[case["case_id"]] = {"a": "llm" if llm_position == "A" else "fallback", "b": "llm" if llm_position == "B" else "fallback"}
        existing_by_id[case_id] = case
        cases = [existing_by_id[f"E{n:03d}"] for n in range(1, position + 1) if f"E{n:03d}" in existing_by_id]

        partial = {
            "dataset": "locked SmartBugs development split",
            "sample_size": len(sample),
            "sampling_seed": args.seed,
            "rating_scale": ["correct", "partly_correct", "wrong"],
            "note": "Raters independently score each explanation as correct, partly_correct, or wrong against the source snippet and finding evidence. Do not share the answer key.",
            "llm_model": config.model if config.api_key else None,
            "blinded_a_b": args.blind,
            "status": "in_progress",
            "cases": cases,
        }
        atomic_write_json(args.output, partial)
        if args.blind:
            key_path = args.answer_key or args.output.with_name(args.output.stem + "_answer_key.json")
            atomic_write_json(key_path, {"answer_key": answer_key})
        print(f"Prepared {position}/{len(sample)}", flush=True)

    result = {
        "dataset": "locked SmartBugs development split",
        "sample_size": len(cases),
        "sampling_seed": args.seed,
        "rating_scale": ["correct", "partly_correct", "wrong"],
        "note": "Raters independently score each explanation as correct, partly_correct, or wrong against the source snippet and finding evidence. Do not share the answer key.",
        "llm_model": config.model if config.api_key else None,
        "blinded_a_b": args.blind,
        "status": "ready_for_raters" if all(case.get("llm_generation_status") == "success" for case in cases) else "incomplete_llm_explanations",
        "cases": cases,
    }
    atomic_write_json(args.output, result)
    if args.blind:
        key_path = args.answer_key or args.output.with_name(args.output.stem + "_answer_key.json")
        atomic_write_json(key_path, {"answer_key": answer_key})
        print(f"Wrote private answer key: {key_path}")
    print(f"Wrote review sheet: {args.output}")


if __name__ == "__main__":
    main()
