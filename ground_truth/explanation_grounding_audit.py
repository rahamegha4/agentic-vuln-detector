"""Heuristically audit grounding of the paired LLM/fallback explanation packet.

This checks lexical/function/line/category/remediation evidence. It is an
automated triage metric, not a substitute for semantic human evaluation.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

try:
    from .evaluation_split import GT_DIR
except ImportError:
    from evaluation_split import GT_DIR

CATEGORY_RULES = {
    "Reentrancy": ("reentrancy", "reentrant", "checks-effects-interactions", "nonreentrant"),
    "AccessControl": ("access control", "access-control", "authorization", "unauthorized", "privilege", "onlyowner", "role-based"),
    "Arithmetic": ("arithmetic", "overflow", "underflow", "safemath", "checked arithmetic"),
    "ExternalCall": ("externalcall", "external call", "low-level call", "unchecked call", "call success", "safeerc20"),
    "OracleRisk": ("oraclerisk", "oracle", "twap", "time-dependent", "price feed", "timestamp manipulation"),
}

REMEDIATION_RULES = {
    "Reentrancy": ("checks-effects-interactions", "checks effects interactions", "reentrancy guard", "nonreentrant", "state before external call"),
    "AccessControl": ("onlyowner", "access control", "authorization", "role-based", "restrict access", "access modifier", "authorized caller", "privilege assignment", "initializer guard", "initialization", "privileged"),
    "Arithmetic": ("checked arithmetic", "safemath", "overflow check", "bounds check", "validate bounds", "input bounds"),
    "ExternalCall": ("check success", "check call success", "check the call", "success result", "revert on failure", "safeerc20", "validate return", "return value"),
    "OracleRisk": ("twap", "oracle", "freshness", "stale data", "price feed", "deviation limit", "manipulation-resistant"),
}

COMMON_NON_ENTITIES = {
    "solidity", "erc20", "safemath", "safeerc20", "twap", "cei", "nonreentrant",
    "msg", "tx", "block", "abi", "require", "assert", "revert", "address",
    "uint", "uint8", "uint16", "uint32", "uint64", "uint128", "uint256",
    "int", "int8", "int16", "int32", "int64", "int128", "int256", "bytes",
    "bytes4", "bytes32", "string", "bool", "payable", "keccak256", "ecrecover",
    "externalcall", "accesscontrol", "oraclerisk", "reentrancy", "arithmetic",
}
COMMON_PROSE_WORDS = {
    "a", "an", "the", "to", "of", "in", "on", "at", "as", "and", "or", "if", "then", "that", "this",
    "could", "would", "should", "may", "might", "can", "will", "before", "after", "while", "when", "where",
    "appears", "seems", "uses", "using", "calls", "called", "updates", "update", "ignores", "accepts", "permits",
    "continues", "performs", "transfers", "relies", "source", "they", "balance", "sharing", "state",
    "require", "requires", "check", "checks", "validate", "validates", "function", "variable", "contract",
    "functionality", "publicly", "protected", "present", "detected", "identified", "given", "reported", "whose", "behavior", "entry",
}


def scrub_comments_and_literals(source: str) -> str:
    """Mask comments and literals while preserving identifier spellings and newlines."""
    chars = list(source)
    i = 0
    state = "code"
    while i < len(chars):
        if state == "code":
            if chars[i:i + 2] == ["/", "/"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "line_comment"
                continue
            if chars[i:i + 2] == ["/", "*"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "block_comment"
                continue
            if chars[i] in ('"', "'"):
                quote = chars[i]
                chars[i] = " "
                state = "string_" + quote
        elif state in ("string_\"", "string_'"):
            quote = state[-1]
            if chars[i] == "\\" and i + 1 < len(chars):
                chars[i] = " "
                if chars[i + 1] != "\n":
                    chars[i + 1] = " "
                i += 2
                continue
            if chars[i] == quote:
                chars[i] = " "
                state = "code"
            elif chars[i] != "\n":
                chars[i] = " "
        elif state == "line_comment":
            if chars[i] == "\n":
                state = "code"
            else:
                chars[i] = " "
        elif state == "block_comment":
            if chars[i:i + 2] == ["*", "/"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "code"
                continue
            if chars[i] != "\n":
                chars[i] = " "
        i += 1
    return "".join(chars)


def contract_identifiers(source: str) -> set[str]:
    code = scrub_comments_and_literals(source)
    return set(re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b", code))


def explanation_text(explanation: dict[str, Any]) -> str:
    return "\n".join(str(explanation.get(key, "")) for key in ("summary", "exploit_scenario", "recommendation"))


def mentions_expected_function(explanation: dict[str, Any], function_name: str) -> bool:
    if not function_name:
        return False
    return re.search(rf"(?<![A-Za-z0-9_$]){re.escape(function_name)}(?![A-Za-z0-9_$])", explanation_text(explanation), re.IGNORECASE) is not None


def cited_line_numbers(text: str) -> list[int]:
    found: list[int] = []
    patterns = (
        r"\bline\s*(\d+)(?:\s*(?:-|–|to)\s*(\d+))?\b",
        r"\blines\s*(\d+)(?:\s*(?:-|–|to)\s*(\d+))?\b",
        r"\bL(\d+)(?:\s*(?:-|–)\s*L?(\d+))?\b",
    )
    for pattern in patterns:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            start = int(match.group(1))
            end = int(match.group(2) or start)
            found.extend(range(min(start, end), max(start, end) + 1))
    return found


def mentions_nearby_line(explanation: dict[str, Any], start: int, end: int) -> bool:
    cited = cited_line_numbers(explanation_text(explanation))
    return any(max(start - 1, 1) <= line <= end + 1 for line in cited)


def category_is_named(explanation: dict[str, Any], category: str) -> bool:
    terms = CATEGORY_RULES.get(category, (category.lower(),))
    text = explanation_text(explanation).lower().replace("_", " ")
    return any(term.lower() in text for term in terms)


def remediation_matches_category(explanation: dict[str, Any], category: str) -> bool:
    recommendation = str(explanation.get("recommendation", "")).lower().replace("_", "-")
    terms = REMEDIATION_RULES.get(category, ())
    return any(term.lower().replace("_", "-") in recommendation for term in terms)


def referenced_code_identifiers(explanation: dict[str, Any]) -> set[str]:
    """Find explicit/code-shaped function or variable references in claims.

    Recommendations are excluded: a remediation may correctly propose a new
    library/guard that is not already present in the contract.
    """
    claims = "\n".join(str(explanation.get(key, "")) for key in ("summary", "exploit_scenario"))
    explicit_references: set[str] = set()
    explicit_references.update(re.findall(r"`([A-Za-z_$][A-Za-z0-9_$.]*)`", claims))
    explicit_references.update(re.findall(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*\)", claims))
    cue_references = set(
        re.findall(
            r"\b(?:function|variable|parameter|modifier|contract|mapping|state\s+variable)\s+(?:named\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\b",
            claims,
            re.IGNORECASE,
        )
    )
    shaped_references: set[str] = set()
    for token in re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b", claims):
        if "_" in token or any(char.isdigit() for char in token) or re.search(r"[a-z][A-Z]", token):
            shaped_references.add(token)
    heuristic_references = {
        reference
        for reference in cue_references | shaped_references
        if reference.lower() not in COMMON_PROSE_WORDS
    }
    return {
        reference
        for reference in explicit_references | heuristic_references
        if reference.lower() not in COMMON_NON_ENTITIES
    }


def explanation_checks(case: dict[str, Any], explanation: dict[str, Any], identifiers: set[str]) -> dict[str, Any]:
    category = str(case.get("category", ""))
    function = str(case.get("function", ""))
    line_start = int(case.get("line_start", 0) or 0)
    line_end = int(case.get("line_end", line_start) or line_start)
    references = referenced_code_identifiers(explanation)
    nonexistent = sorted(reference for reference in references if reference not in identifiers)
    return {
        "correct_function_named": mentions_expected_function(explanation, function),
        "correct_or_nearby_line_cited": mentions_nearby_line(explanation, line_start, line_end),
        "correct_category_named": category_is_named(explanation, category),
        "no_nonexistent_function_or_variable_named": not nonexistent,
        "remediation_matches_category": remediation_matches_category(explanation, category),
        "nonexistent_code_identifiers": nonexistent,
    }


def _summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    criteria = (
        "correct_function_named",
        "correct_or_nearby_line_cited",
        "correct_category_named",
        "no_nonexistent_function_or_variable_named",
        "remediation_matches_category",
    )
    result: dict[str, Any] = {"n": len(rows), "criteria": {}}
    for criterion in criteria:
        passed = sum(bool(row["checks"][criterion]) for row in rows)
        result["criteria"][criterion] = {
            "passed": passed,
            "total": len(rows),
            "pass_rate": round(passed / len(rows), 4) if rows else None,
        }
    result["all_criteria_passed"] = sum(all(row["checks"][c] for c in criteria) for row in rows)
    return result


def audit(packet_path: Path, answer_key_path: Path) -> dict[str, Any]:
    packet = json.loads(packet_path.read_text(encoding="utf-8"))
    answer_key = json.loads(answer_key_path.read_text(encoding="utf-8"))["answer_key"]
    llm_rows = []
    fallback_rows = []
    for case in packet.get("cases", []):
        source_path = GT_DIR / case["source_path"]
        source = source_path.read_text(encoding="utf-8")
        identifiers = contract_identifiers(source)
        mapping = answer_key[case["case_id"]]
        for slot in ("a", "b"):
            label = mapping[slot]
            explanation = case.get(f"explanation_{slot}")
            if not isinstance(explanation, dict):
                continue
            row = {
                "case_id": case["case_id"],
                "checks": explanation_checks(case, explanation, identifiers),
            }
            (llm_rows if label == "llm" else fallback_rows).append(row)

    return {
        "dataset": packet.get("dataset"),
        "sample_size": len(packet.get("cases", [])),
        "audit_method": "Deterministic lexical/rule-based checks against the locked development source and finding metadata. Does not establish semantic truth; use as an automated screen, not an expert review substitute.",
        "prompt_conditioning_note": "The explanation generator is supplied the finding function and category, so those two pass rates are instruction-following checks, not independent evidence of semantic grounding. It is also now supplied the cited line range; the line check measures whether the generated text actually cites it.",
        "meaningful_grounding_checks": ["correct_or_nearby_line_cited", "no_nonexistent_function_or_variable_named", "remediation_matches_category"],
        "llm_model": packet.get("llm_model"),
        "llm_explanations": _summarize(llm_rows),
        "fallback_explanations": _summarize(fallback_rows),
        "per_case": {"llm": llm_rows, "fallback": fallback_rows},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit explanation grounding against source and finding metadata")
    parser.add_argument("packet", type=Path, nargs="?", default=GT_DIR / "development_explanation_review_blinded.json")
    parser.add_argument("--answer-key", type=Path, default=GT_DIR / "development_explanation_review_blinded_answer_key.json")
    parser.add_argument("--output", type=Path, default=GT_DIR / "development_explanation_grounding_audit.json")
    args = parser.parse_args()
    result = audit(args.packet, args.answer_key)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "per_case"}, indent=2))


if __name__ == "__main__":
    main()
