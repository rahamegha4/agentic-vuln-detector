from __future__ import annotations

import re
from collections import defaultdict, deque
from typing import Mapping

from .parser import parse_contract

CATEGORY_NAMES = {
    "Reentrancy": "reentrancy",
    "AccessControl": "access_control",
    "Arithmetic": "arithmetic",
    "ExternalCall": "unchecked_low_level_calls",
    "OracleRisk": "time_manipulation",
}
DEFAULT_CONFIDENCE_THRESHOLDS = {
    "reentrancy": 0.60,
    "access_control": 0.60,
    "arithmetic": 0.60,
    "unchecked_low_level_calls": 0.60,
    "time_manipulation": 0.60,
}


def _reachable_functions(contract_source: str) -> set[str]:
    contract = parse_contract(contract_source)
    function_names = {func.name for func in contract.functions}
    versions = [
        tuple(int(part) for part in version.split("."))
        for version in re.findall(r"pragma\s+solidity\s+[^;]*?(\d+\.\d+\.\d+)", contract_source)
    ]
    compiler_version = max(versions) if versions else None
    graph: dict[str, set[str]] = defaultdict(set)
    entries: set[str] = set()

    for func in contract.functions:
        declaration = re.search(r"\bfunction\s+[A-Za-z_]\w*\s*\([^)]*\)([^{};]*)", func.source, re.IGNORECASE)
        visibility_text = declaration.group(1) if declaration else func.source.split("{", 1)[0]
        if re.search(r"\b(?:private|internal)\b", visibility_text, re.IGNORECASE):
            externally_callable = False
        elif re.search(r"\b(?:public|external)\b", visibility_text, re.IGNORECASE):
            externally_callable = True
        else:
            # Solidity before 0.5 defaults function visibility to public.
            externally_callable = (compiler_version is None or compiler_version < (0, 5, 0)) and func.name != "constructor"
        if externally_callable:
            entries.add(func.name)
        calls = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", func.source))
        graph[func.name].update(calls.intersection(function_names))

    reachable = set(entries)
    queue = deque(entries)
    while queue:
        current = queue.popleft()
        for called in graph.get(current, ()):
            if called not in reachable:
                reachable.add(called)
                queue.append(called)
    return reachable


def _finding_source_region(item, contract_source: str) -> str:
    lines = contract_source.splitlines()
    start = max(1, int(getattr(item, "line_start", 1) or 1))
    end = max(start, int(getattr(item, "line_end", start) or start))
    return "\n".join(lines[start - 1:min(end, len(lines))]).lower()


def validate_findings(
    findings,
    contract_source: str = "",
    confidence_thresholds: Mapping[str, float] | None = None,
):
    """Deduplicate and filter findings using local evidence and source reachability.

    Thresholds are keyed by normalized category and are intended to be tuned on
    development data only. The default remains conservative but configurable.
    """
    thresholds = dict(DEFAULT_CONFIDENCE_THRESHOLDS)
    if confidence_thresholds:
        for category, threshold in confidence_thresholds.items():
            value = float(threshold)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"Confidence threshold for {category} must be in [0, 1]")
            thresholds[category.lower()] = value

    reachable = _reachable_functions(contract_source) if contract_source else set()
    seen = set()
    validated = []

    for item in findings:
        key = (item.type, item.function, item.line_start, item.line_end)
        if key in seen:
            continue

        category = CATEGORY_NAMES.get(item.type, item.type).lower()
        threshold = thresholds.get(category, 0.60)
        confidence = float(getattr(item, "confidence", 0.0))
        if confidence < threshold:
            continue

        function = (getattr(item, "function", "") or "").strip()
        if contract_source and function and function not in reachable:
            continue

        evidence = " ".join(getattr(item, "evidence", []) or []).lower()
        local_source = _finding_source_region(item, contract_source)

        if item.type == "OracleRisk":
            time_condition = bool(re.search(r"(?:block\.timestamp|block\.number|blockhash|\bnow\b)", local_source))
            decision_context = bool(re.search(r"(?:winner|lottery|jackpot|payout|prize|bet|roulette|random|seed|draw|roll|%\s*\d+)", local_source))
            value_effect = bool(re.search(r"(?:\.send\s*\(|\.transfer\s*\(|\.call\s*(?:\{|\()|winner\s*=|payout\s*=|prize\s*=)", local_source))
            evidence_context = any(word in evidence for word in ("predictable", "random", "winner", "payout", "block-derived"))
            if not (time_condition and decision_context and (value_effect or evidence_context)):
                continue

        if item.type == "Arithmetic":
            state_evidence = any(word in evidence for word in ("mapping", "state", "balance", "supply", "count", "total"))
            if not state_evidence:
                continue
            function_source = ""
            if contract_source and function:
                parsed_contract = parse_contract(contract_source)
                function_source = next((func.source.lower() for func in parsed_contract.functions if func.name == function), "")
            arithmetic_source = function_source or local_source
            pragma_match = re.search(r"pragma\s+solidity\s+([^;]+);", contract_source)
            version_match = re.search(r"(\d+)\.(\d+)\.(\d+)", pragma_match.group(1)) if pragma_match else None
            compiler_version = tuple(map(int, version_match.groups())) if version_match else None
            if compiler_version and compiler_version >= (0, 8, 0) and "unchecked" not in arithmetic_source:
                continue
            if re.search(r"\.\s*(?:add|sub|mul|div)\s*\(", arithmetic_source):
                continue
            guarded_balance_debit = bool(
                re.search(r"require\s*\([^;]*\[[^\]]+\]\s*>=\s*[a-z_]\w*\s*\)\s*;", arithmetic_source)
                and re.search(r"\b[a-z_]\w*\s*\[[^\]]+\]\s*-=?\s*[a-z_]\w*\s*;", arithmetic_source)
            )
            if guarded_balance_debit:
                continue

        if item.type == "ExternalCall":
            call_expression = r"(?:\.send\s*\(|\.call\s*(?:\{|\.)|\.delegatecall\s*\(|\.callcode\s*\()"
            calls = list(re.finditer(call_expression, local_source))
            if not calls:
                continue
            checked = False
            for call in calls:
                prefix = local_source[max(0, call.start() - 120):call.start()]
                assignment = re.search(r"\b([A-Za-z_]\w*)\s*,?\s*(?:\)|=)\s*$", prefix)
                following_statement = local_source[call.end():].split(";", 1)[0]
                if assignment and re.search(
                    r"\b(?:require|assert)\s*\(\s*!?\s*" + re.escape(assignment.group(1)) + r"\b|"
                    r"\bif\s*\(\s*!?\s*" + re.escape(assignment.group(1)) + r"\b",
                    following_statement,
                ):
                    checked = True
                    break
            if checked or re.search(r"\b(?:require|assert)\s*\(\s*(?:success|ok|sent)\b", local_source):
                continue

        if item.type == "AccessControl":
            privilege_context = any(word in evidence for word in ("privileged", "owner", "role", "tx.origin", "initializer", "constructor"))
            privilege_context = privilege_context or any(word in evidence for word in ("indexed state write", "array-length decrement"))
            if not privilege_context:
                continue

        seen.add(key)
        validated.append(item)

    return validated
