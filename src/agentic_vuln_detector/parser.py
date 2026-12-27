import re
from dataclasses import dataclass
from typing import List


@dataclass
class FunctionInfo:
    name: str
    start_line: int
    end_line: int
    source: str


@dataclass
class ContractInfo:
    contract_name: str
    source: str
    functions: List[FunctionInfo]


def _find_function_ranges(source: str):
    # Preserve line numbers while removing comments before scanning declarations;
    # NatSpec frequently contains phrases such as "function for ...".
    analysis_source = re.sub(
        r"//[^\n]*|/\*[\s\S]*?\*/",
        lambda match: "\n" * match.group(0).count("\n"),
        source,
    )
    lines = analysis_source.splitlines()
    ranges = []

    for i, line in enumerate(lines):
        declaration = re.search(r"\b(?:function\s+(\w+)|constructor\s*(?:\([^)]*\))?|function\s*\([^)]*\))", line)
        if not declaration:
            continue

        start = i + 1
        semicolon = line.find(";")
        opening_brace = line.find("{")
        if semicolon >= 0 and (opening_brace < 0 or semicolon < opening_brace):
            name_match = re.search(r"\bfunction\s+(\w+)", line)
            name = name_match.group(1) if name_match else "fallback"
            ranges.append((start, start, name))
            continue

        brace_depth = 0
        found_open = False
        end = start
        for j in range(i, len(lines)):
            current = lines[j]
            brace_depth += current.count("{")
            brace_depth -= current.count("}")
            if "{" in current:
                found_open = True
            if found_open and brace_depth <= 0:
                end = j + 1
                break

        name_match = re.search(r"\bfunction\s+(\w+)", line)
        if name_match:
            name = name_match.group(1)
        elif re.search(r"\bconstructor\b", line):
            name = "constructor"
        else:
            name = "fallback"
        ranges.append((start, end, name))

    # A declaration split across lines still needs to be recovered.
    if not ranges:
        text = "\n".join(lines)
        for match in re.finditer(r"\b(?:function\s+(\w+)|constructor\s*)", text):
            name = match.group(1) or "constructor"
            line = text.count("\n", 0, match.start()) + 1
            ranges.append((line, line, name))

    return ranges


def parse_contract(source: str) -> ContractInfo:
    contract_name_match = re.search(r"(?:contract|library|interface)\s+(\w+)", source)
    contract_name = contract_name_match.group(1) if contract_name_match else "UnknownContract"
    lines = source.splitlines()
    function_ranges = _find_function_ranges(source)
    functions = []

    for start_line, end_line, name in function_ranges:
        function_lines = lines[start_line - 1:end_line]
        function_source = "\n".join(function_lines).strip()
        if function_source:
            functions.append(FunctionInfo(name=name, start_line=start_line, end_line=end_line, source=function_source))

    return ContractInfo(contract_name=contract_name, source=source, functions=functions)
