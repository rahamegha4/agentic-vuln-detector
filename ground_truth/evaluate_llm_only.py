"""LLM-only Solidity vulnerability detector baseline; development by default."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from urllib import error, request

from evaluation_split import GT_DIR, load_split_index
from evaluate_framework_ground_truth import (
    CATEGORY_MAP,
    enrich_ground_truth_entries,
    metrics,
    one_to_one_matches,
)
from agentic_vuln_detector.config import get_llm_config
from agentic_vuln_detector.models import Finding

OUTPUT_PATH = GT_DIR / "llm_only_development.json"

SYSTEM_PROMPT = (
    "You are a careful Solidity smart-contract security auditor. Return only valid JSON. "
    "Do not infer vulnerabilities from comments; inspect executable Solidity code. "
    "Report only concrete findings with category, severity, function, line_start, line_end, "
    "confidence from 0 to 1, and concise evidence. Categories: Reentrancy, AccessControl, "
    "Arithmetic, ExternalCall, OracleRisk. If there are no findings, return {\"findings\": []}."
)

SOLIDITY_KEYWORDS = set("""
    abstract after alias apply as assembly auto break case catch constant constructor
    continue contract default define destructor do else emit enum event external
    fallback false for from function if immutable import in indexed interface internal
    is let library mapping memory modifier new payable override private public pure
    receive recursive returns return revert selfdestruct storage struct suicide
    super this throw true try tuple type using view virtual while unchecked calldata
    pragma solidity
""".split())
SOLIDITY_BUILTINS = set("""
    address bool string bytes byte int uint fixed ufixed var payable wei gwei ether
    now msg tx block abi require assert revert keccak256 sha256 ripemd160 ecrecover
    addmod mulmod gasleft blockhash selfdestruct type
""".split())
SOLIDITY_BUILTINS.update("""
    sender value data origin gas timestamp number difficulty coinbase balance code length
    transfer send call staticcall delegatecall push pop encode decode selector signature
""".split())


def atomic_write_json(path: Path, payload: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def strip_solidity_comments(source: str) -> str:
    """Replace Solidity comments with spaces while preserving line numbers and strings."""
    chars = list(source)
    i = 0
    state = "code"
    while i < len(chars):
        if state == "code":
            if chars[i:i+2] == ["/", "*"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "block"
                continue
            if chars[i:i+2] == ["/", "/"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "line"
                continue
            if chars[i] == '"':
                state = "string"
            elif chars[i] == "'":
                state = "char"
        elif state in ("string", "char"):
            quote = '"' if state == "string" else "'"
            if chars[i] == "\\" and i + 1 < len(chars):
                i += 2
                continue
            if chars[i] == quote:
                state = "code"
        elif state == "line":
            if chars[i] == "\n":
                state = "code"
            else:
                chars[i] = " "
        elif state == "block":
            if chars[i:i+2] == ["*", "/"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "code"
                continue
            if chars[i] != "\n":
                chars[i] = " "
        i += 1
    return "".join(chars)


def call_model(source: str, config, retries: int = 2) -> tuple[list[Finding], str, dict, int]:
    payload = {
        "model": config.model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Audit this Solidity source. Use 1-based source lines.\n\n" + source},
        ],
        "temperature": config.temperature,
        "max_completion_tokens": 2500,
    }
    headers = {"Authorization": f"Bearer {config.api_key}", "Content-Type": "application/json"}
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    for attempt in range(retries + 1):
        req = request.Request(
            f"{config.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=max(config.timeout, 60)) as response:
                body = json.loads(response.read().decode("utf-8"))
            usage.update({key: body.get("usage", {}).get(key, 0) for key in usage})
            content = body["choices"][0]["message"]["content"]
            content = re.sub(r"^\s*```(?:json)?\s*|\s*```\s*$", "", content.strip(), flags=re.IGNORECASE)
            parsed = json.loads(content)
            findings = []
            for entry in parsed.get("findings", []):
                category = str(entry.get("category", ""))
                model_type = next((name for name, normalized in CATEGORY_MAP.items() if normalized == category or name.lower() == category.lower()), None)
                if not model_type:
                    continue
                findings.append(Finding(
                    type=model_type,
                    severity=str(entry.get("severity", "Medium")),
                    score=float(entry.get("confidence", 0.5)) * 5,
                    confidence=max(0.0, min(1.0, float(entry.get("confidence", 0.5)))),
                    function=str(entry.get("function", "")),
                    line_start=max(1, int(entry.get("line_start", 1))),
                    line_end=max(1, int(entry.get("line_end", entry.get("line_start", 1)))),
                    evidence=[str(value) for value in entry.get("evidence", [])],
                ))
            return deduplicate_findings(findings), "ok", usage, attempt + 1
        except error.HTTPError as exc:
            status = f"error:HTTP_{exc.code}"
            if exc.code not in (429, 500, 502, 503, 504) or attempt == retries:
                return [], status, usage, attempt + 1
        except (error.URLError, TimeoutError, KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
            status = f"error:{type(exc).__name__}"
            if attempt == retries:
                return [], status, usage, attempt + 1
        if attempt < retries:
            time.sleep(2 ** attempt)
    return [], "error:Unknown", usage, retries + 1


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    unique = []
    seen = set()
    for finding in findings:
        key = (
            finding.type,
            finding.function,
            finding.line_start,
            finding.line_end,
        )
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def score_run(index: list[dict], predictions: dict[str, list[Finding]]) -> dict:
    tp = fp = fn = 0
    per_category = {}
    contract_metrics = []
    for item in index:
        source = strip_solidity_comments((GT_DIR / item["path"]).read_text(encoding="utf-8"))
        findings = predictions.get(item["path"], [])
        gt = enrich_ground_truth_entries(source, item["vulnerabilities"])
        finding_dicts = [finding.to_dict() for finding in findings]
        matches, matched_findings, matched_gt = one_to_one_matches(finding_dicts, gt)
        ctp, cfp, cfn = len(matches), len(findings) - len(matched_findings), len(gt) - len(matched_gt)
        tp += ctp
        fp += cfp
        fn += cfn
        contract_metrics.append({"path": item["path"], "tp": ctp, "fp": cfp, "fn": cfn})
        matched_pairs = [(finding_id, gt_id) for finding_id, gt_id, _ in matches]
        cats = {entry["category"] for entry in gt} | {CATEGORY_MAP.get(f.type, "other") for f in findings}
        for category in cats:
            counts = per_category.setdefault(category, {"tp": 0, "fp": 0, "fn": 0})
            gt_ids = {i for i, entry in enumerate(gt) if entry["category"] == category}
            finding_ids = {i for i, finding in enumerate(findings) if CATEGORY_MAP.get(finding.type, "other") == category}
            ctp_cat = sum(1 for fi, gi in matched_pairs if fi in finding_ids and gi in gt_ids)
            counts["tp"] += ctp_cat
            counts["fp"] += len(finding_ids) - ctp_cat
            counts["fn"] += len(gt_ids) - ctp_cat
    return {
        **metrics(tp, fp, fn),
        "per_category": {key: metrics(**counts) for key, counts in sorted(per_category.items())},
        "contract_metrics": contract_metrics,
    }


def rename_solidity_identifiers(source: str) -> str:
    """Pseudonymize user identifiers consistently without changing line positions."""
    source = re.sub(
        r"(\bimport\b[^;\n]*?)(['\"])([^'\"]+)(['\"])",
        lambda match: f'{match.group(1)}"dependency.sol"',
        source,
    )
    token_re = re.compile(r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[A-Za-z_$][A-Za-z0-9_$]*|.)', re.DOTALL)

    def is_user_identifier(token: str) -> bool:
        return (
            re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", token) is not None
            and token not in SOLIDITY_KEYWORDS
            and token not in SOLIDITY_BUILTINS
            and re.fullmatch(r"(?:u?int\d*|bytes\d*|u?fixed\d*x\d*)", token) is None
        )

    names = {m.group(0) for m in token_re.finditer(source) if is_user_identifier(m.group(0))}
    mapping = {name: f"identifier_{i:04d}" for i, name in enumerate(sorted(names), start=1)}

    def replace(match: re.Match[str]) -> str:
        token = match.group(0)
        return mapping.get(token, token) if is_user_identifier(token) else token

    return token_re.sub(replace, source)


def main() -> None:
    parser = argparse.ArgumentParser(description="LLM-only Solidity vulnerability detector")
    parser.add_argument("--split", choices=("development", "heldout", "all"), default="development")
    parser.add_argument("--final-evaluation", action="store_true")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--rename-identifiers", action="store_true", help="Pseudonymize identifiers in prompt source")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be at least one")

    index = load_split_index(args.split, final_evaluation=args.final_evaluation)
    if args.limit:
        index = index[:args.limit]
    config = get_llm_config()
    if not config.api_key:
        raise SystemExit("OPENAI_API_KEY is required for the LLM-only baseline.")

    output = args.output or GT_DIR / f"llm_only_{args.split}.json"
    existing = json.loads(output.read_text(encoding="utf-8")) if args.resume and output.exists() else None
    if existing and (
        existing.get("dataset") != f"SmartBugs {args.split} split"
        or existing.get("model") != config.model
        or existing.get("temperature") != config.temperature
        or existing.get("contracts") != len(index)
        or existing.get("rename_identifiers", False) != args.rename_identifiers
    ):
        raise SystemExit("Cannot resume: saved run configuration does not match.")

    run_results = list(existing.get("runs", [])) if existing else []
    for run_number in range(1, args.runs + 1):
        run_index = run_number - 1
        old_run = run_results[run_index] if run_index < len(run_results) else {"run": run_number, "records": []}
        records_by_path = {row["path"]: row for row in old_run.get("records", [])}
        predictions = {
            path: [Finding(**{key: value for key, value in finding.items() if key in Finding.__dataclass_fields__}) for finding in row.get("findings", [])]
            for path, row in records_by_path.items()
        }
        for item_number, item in enumerate(index, start=1):
            if item["path"] in records_by_path:
                continue
            source = (GT_DIR / item["path"]).read_text(encoding="utf-8")
            prompt_source = strip_solidity_comments(source)
            if args.rename_identifiers:
                prompt_source = rename_solidity_identifiers(prompt_source)
            started = time.perf_counter()
            findings, status, usage, attempts = call_model(prompt_source, config)
            elapsed = round(time.perf_counter() - started, 3)
            predictions[item["path"]] = findings
            records_by_path[item["path"]] = {
                "path": item["path"], "status": status, "finding_count": len(findings),
                "elapsed_seconds": elapsed, "attempts": attempts, "usage": usage,
                "findings": [finding.to_dict() for finding in findings],
            }
            partial_run = {
                "run": run_number, **score_run(index, predictions),
                "records": [records_by_path[x["path"]] for x in index if x["path"] in records_by_path],
                "status": "in_progress",
            }
            if run_index < len(run_results):
                run_results[run_index] = partial_run
            else:
                run_results.append(partial_run)
            atomic_write_json(output, {
                "dataset": f"SmartBugs {args.split} split", "model": config.model,
                "temperature": config.temperature, "contracts": len(index),
                "runs_requested": args.runs, "rename_identifiers": args.rename_identifiers,
                "prompt_cleaning": "comments stripped; user identifiers pseudonymized" if args.rename_identifiers else "comments stripped",
                "runs": run_results,
            })
            print(f"[LLM-only run {run_number}/{args.runs}] {item_number}/{len(index)}", flush=True)

        completed_run = {
            "run": run_number, **score_run(index, predictions),
            "records": [records_by_path[x["path"]] for x in index if x["path"] in records_by_path],
        }
        if run_index < len(run_results):
            run_results[run_index] = completed_run
        else:
            run_results.append(completed_run)

    result = {
        "dataset": f"SmartBugs {args.split} split", "model": config.model,
        "temperature": config.temperature, "contracts": len(index),
        "runs_requested": args.runs, "rename_identifiers": args.rename_identifiers,
        "prompt_cleaning": "comments stripped; user identifiers pseudonymized" if args.rename_identifiers else "comments stripped",
        "runs": run_results,
    }
    atomic_write_json(output, result)
    print(json.dumps({key: value for key, value in result.items() if key != "runs"}, indent=2))


if __name__ == "__main__":
    main()
