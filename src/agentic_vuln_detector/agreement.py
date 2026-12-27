"""Pure helpers for the frozen three-run category-and-line agreement policy."""

from __future__ import annotations

from typing import Any, Iterable

CATEGORY_MAP = {
    "reentrancy": "reentrancy",
    "accesscontrol": "access_control",
    "access_control": "access_control",
    "arithmetic": "arithmetic",
    "externalcall": "unchecked_low_level_calls",
    "external_call": "unchecked_low_level_calls",
    "unchecked_low_level_calls": "unchecked_low_level_calls",
    "oraclerisk": "time_manipulation",
    "oracle_risk": "time_manipulation",
    "time_manipulation": "time_manipulation",
}


def _get(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def normalized_category(item: Any) -> str:
    raw = _get(item, "type", _get(item, "category", "other"))
    value = str(raw or "other").replace(" ", "_").lower()
    return CATEGORY_MAP.get(value, value)


def source_range(item: Any) -> tuple[int, int]:
    lines = _get(item, "lines")
    if lines:
        start, end = min(int(value) for value in lines), max(int(value) for value in lines)
    else:
        start = int(_get(item, "line_start", 0) or 0)
        end = int(_get(item, "line_end", start) or start)
    return start, max(start, end)


def line_gap(left: Any, right: Any) -> tuple[int, int]:
    left_start, left_end = source_range(left)
    right_start, right_end = source_range(right)
    overlap = max(0, min(left_end, right_end) - max(left_start, right_start) + 1)
    gap = 0 if overlap else max(0, max(left_start, right_start) - min(left_end, right_end))
    return gap, overlap


def matched_prediction_indices(left: list[Any], right: list[Any]) -> tuple[set[int], set[int]]:
    """One-to-one matching by category and line proximity, closest gap first."""
    candidates = []
    for left_index, left_item in enumerate(left):
        for right_index, right_item in enumerate(right):
            if normalized_category(left_item) != normalized_category(right_item):
                continue
            gap, overlap = line_gap(left_item, right_item)
            if gap <= 1:
                candidates.append((gap, -overlap, left_index, right_index))
    matched_left: set[int] = set()
    matched_right: set[int] = set()
    for _, _, left_index, right_index in sorted(candidates):
        if left_index not in matched_left and right_index not in matched_right:
            matched_left.add(left_index)
            matched_right.add(right_index)
    return matched_left, matched_right


def agreement_veto_indices(
    deterministic_findings: list[Any],
    llm_findings_by_run: list[list[Any]],
    *,
    run_success: Iterable[bool] | None = None,
    quorum: int = 2,
) -> set[int]:
    """Return deterministic finding indices lacking LLM agreement.

    Exactly three independent runs and a 2-of-3 quorum are the frozen default.
    If any model run failed or is missing, fail open and veto nothing.
    """
    successes = list(run_success) if run_success is not None else [True] * len(llm_findings_by_run)
    if len(llm_findings_by_run) != 3 or len(successes) != 3 or not all(successes):
        return set()
    if quorum != 2:
        raise ValueError("The frozen agreement policy requires a 2-of-3 quorum")

    support = [0] * len(deterministic_findings)
    for run_findings in llm_findings_by_run:
        matched_deterministic, _ = matched_prediction_indices(deterministic_findings, run_findings)
        for index in matched_deterministic:
            support[index] += 1
    return {index for index, votes in enumerate(support) if votes < quorum}


def retain_agreement_findings(
    deterministic_findings: list[Any],
    llm_findings_by_run: list[list[Any]],
    *,
    run_success: Iterable[bool] | None = None,
) -> list[Any]:
    vetoed = agreement_veto_indices(
        deterministic_findings,
        llm_findings_by_run,
        run_success=run_success,
        quorum=2,
    )
    return [finding for index, finding in enumerate(deterministic_findings) if index not in vetoed]
