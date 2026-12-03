from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List


@dataclass
class FunctionGraphNode:
    name: str
    start_line: int
    end_line: int
    source: str
    calls: List[str] = field(default_factory=list)
    state_writes: List[str] = field(default_factory=list)
    external_calls: List[str] = field(default_factory=list)
    modifiers: List[str] = field(default_factory=list)
    value_transfer: bool = False


@dataclass
class ContractGraph:
    contract_name: str
    functions: List[FunctionGraphNode] = field(default_factory=list)


def _extract_function_calls(source: str):
    calls = []
    for match in re.finditer(r"([A-Za-z_]\w*)\s*\(", source):
        name = match.group(1)
        if name not in {"require", "assert", "revert", "if", "for", "while"}:
            calls.append(name)
    return calls


def _extract_state_writes(source: str):
    writes = []
    for match in re.finditer(r"\b([A-Za-z_]\w*)\s*(?:\+\+|--|(?:[-+*/]?=))", source):
        name = match.group(1)
        if name not in {"require", "assert", "revert", "if", "for", "while", "return"}:
            writes.append(name)
    return writes


def build_contract_graph(contract) -> ContractGraph:
    functions = []
    for func in contract.functions:
        text = func.source.lower()
        calls = _extract_function_calls(text)
        state_writes = _extract_state_writes(text)
        external_calls = []
        for token in [".call{value", ".call(", ".transfer(", ".send(", "call.value"]:
            if token in text:
                external_calls.append(token)
        modifiers = []
        for candidate in ["onlyowner", "onlyadmin", "onlyseller", "owner", "admin"]:
            if candidate in text:
                modifiers.append(candidate)
        functions.append(
            FunctionGraphNode(
                name=func.name,
                start_line=func.start_line,
                end_line=func.end_line,
                source=func.source,
                calls=calls,
                state_writes=state_writes,
                external_calls=external_calls,
                modifiers=modifiers,
                value_transfer=(".call{value" in text or "call.value" in text or ".transfer(" in text or ".send(" in text),
            )
        )
    return ContractGraph(contract_name=contract.contract_name, functions=functions)
