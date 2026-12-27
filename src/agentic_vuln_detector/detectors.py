import re

from .models import Finding


def _strip_comments(source):
    def preserve_newlines(match):
        return "\n" * match.group(0).count("\n")
    return re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", preserve_newlines, source)


def _build_finding(vuln_type, severity, score, confidence, function, start, end, evidence):
    return Finding(
        type=vuln_type,
        severity=severity,
        score=score,
        confidence=confidence,
        function=function,
        line_start=start,
        line_end=end,
        evidence=evidence,
    )


def _modifier_flow(contract, func):
    modifier_names = re.findall(r"\bmodifier\s+([A-Za-z_]\w*)", contract.source, re.IGNORECASE)
    flow_text = func.source

    for modifier_name in modifier_names:
        pattern = re.compile(
            r"\bmodifier\s+" + re.escape(modifier_name) + r"[^\{]*\{(.*?)\}",
            re.IGNORECASE | re.DOTALL,
        )
        body_match = pattern.search(contract.source)
        if body_match and re.search(r"\b" + re.escape(modifier_name) + r"\b", func.source, re.IGNORECASE):
            flow_text += "\n" + body_match.group(1)

    role_names = re.findall(r"\b([A-Za-z_]\w*(?:Role|Admin|Owner|Minter|Pauser|Whitelist))\b", contract.source, re.IGNORECASE)
    for role_name in role_names:
        if re.search(r"\b" + re.escape(role_name) + r"\b", func.source, re.IGNORECASE):
            flow_text += "\nrole:" + role_name

    role_calls = re.findall(r"\b(?:only[A-Za-z0-9_]*|has[A-Za-z0-9]*Role|hasRole)\b", flow_text, re.IGNORECASE)
    return flow_text, role_calls


def detect_reentrancy(contract):
    findings = []
    state_variables = set(re.findall(
        r"\b(?:uint\d*|int\d*|address|bool|bytes\d*|mapping\s*\([^;]+?\))\s+(?:(?:public|private|internal|constant|immutable)\s+)*([A-Za-z_]\w*)\s*(?:[;=])",
        contract.source,
        re.IGNORECASE,
    ))
    for func in contract.functions:
        text = _strip_comments(func.source).lower()
        external_call = re.search(r"(?:\.call\s*\{|\.call\s*\(|call\.value)", text)
        if external_call:
            call_prefix = text[max(0, external_call.start() - 90):external_call.start()]
            value_call = bool(re.search(r"\.call\s*\{\s*value|\.call\.value", text))
            attacker_controlled_target = bool(re.search(r"(?:msg\.sender|msg\.origin|\btarget\b|\brecipient\b|\b_to\b|\bto\b)\s*\.\s*$", call_prefix))
            writes_after_call = False
            for variable in state_variables:
                write = re.search(r"\b" + re.escape(variable.lower()) + r"\s*(?:\[[^\]]+\]\s*)?(?:=|\+=|-=|\*=|/=|\+\+|--)", text[external_call.end():])
                if write:
                    writes_after_call = True
                    break
            balance_pattern = re.search(r"\b(?:balances?|credits?|shares?|deposits?|withdrawn|locked|state)\s*\[[^\]]+\]\s*(?:=|\+=|-=|\*=|/=)", text[external_call.end():])
            if (writes_after_call or balance_pattern) and (value_call or attacker_controlled_target):
                evidence = []
                if ".call{value" in text or "call.value" in text:
                    evidence.append("low-level call with value transfer")
                evidence.append("state update occurs after external call")
                findings.append(_build_finding("Reentrancy", "Critical", 4.8, 0.92, func.name, func.start_line, func.end_line, evidence))
    return findings


def detect_access_control(contract):
    findings = []
    contract_names = {"constructor"}
    pragma_match = re.search(r"pragma\s+solidity\s+([^;]+);", contract.source)
    version_match = re.search(r"(\d+)\.(\d+)\.(\d+)", pragma_match.group(1)) if pragma_match else None
    compiler_version = tuple(map(int, version_match.groups())) if version_match else None
    if compiler_version is None or compiler_version < (0, 5, 0):
        contract_names.add(contract.contract_name.lower())

    owner_guard = re.compile(
        r"(?:only[_]?[A-Za-z0-9_]+|has[A-Za-z]*Role\s*\(|hasrole\s*\(|authorized\s*\(|auth\s*\()",
        re.IGNORECASE,
    )
    owner_require = re.compile(
        r"(?:require\s*\(\s*msg\.sender\s*==\s*owner\s*\)|"
        r"require\s*\(\s*owner\s*==\s*msg\.sender\s*\)|"
        r"(?:require|assert|if)\s*\([^;]*(?:msg\.sender\s*==\s*(?:owner|newowner|admin|authorized)|(?:owner|newowner|admin|authorized)\s*==\s*msg\.sender)[^;]*\)|"
        r"require\s*\([^;]*(?:roles?|admins?|whitelist)[^;]*\)|"
        r"(?:roles?|admins?)\s*\[\s*msg\.sender\s*\])",
        re.IGNORECASE,
    )

    for func in contract.functions:
        text = _strip_comments(func.source).lower()
        if re.search(r"\b(?:internal|private)\b", func.source, re.IGNORECASE):
            continue
        if not re.search(r"\{", func.source) or re.search(r"\b(?:view|pure|constant)\b", func.source.split("{", 1)[0], re.IGNORECASE):
            continue

        privileged_keywords = (
            "owner", "setowner", "changeowner", "transferownership",
            "withdraw", "selfdestruct", "delegatecall", "mint", "burn",
            "initialize", "init", "admin", "role",
        )
        sensitive = any(keyword in text for keyword in privileged_keywords)
        indexed_write_pattern = r"\b[A-Za-z_]\w*\s*\[\s*(?:idx|index|i|key|slot|position|offset)\s*\]\s*=(?!=)"
        array_pop_pattern = r"\b[A-Za-z_]\w*\s*\.\s*length\s*--"
        sensitive = sensitive or bool(re.search(indexed_write_pattern, text)) or bool(re.search(array_pop_pattern, text))
        if not sensitive:
            continue

        flow_text, role_calls = _modifier_flow(contract, func)
        guarded = bool(owner_guard.search(flow_text)) or bool(owner_require.search(flow_text))
        if not guarded:
            guarded = bool(re.search(
                r"if\s*\([^)]*(?:ownerindex|isowner|roles?|admins?|authorized)[^)]*\)\s*(?:\{\s*)?return\b",
                text,
                re.IGNORECASE,
            ))
        owner_assignment = bool(re.search(r"\b(?:owner|admin|authority|role)\s*(?:=|\[[^\]]+\]\s*=)", text, re.IGNORECASE))
        tx_origin = bool(re.search(r"\btx\.origin\b", text, re.IGNORECASE)) and bool(re.search(r"\b(?:owner|admin|role|authority)\b", text, re.IGNORECASE))
        signature = func.source.split("{", 1)[0]
        public_external = bool(re.search(r"\b(?:public|external)\b", signature, re.IGNORECASE))

        wrong_constructor = (
            func.name.lower() not in ({"constructor"} | contract_names)
            and owner_assignment
            and public_external
            and func.name.lower() not in {"withdraw", "setowner", "changeowner", "transferownership"}
        )

        privilege_state_write = bool(re.search(
            r"\b(?:owner|admin|role|authority|whitelist|minter|pauser|blacklist)\b",
            text,
            re.IGNORECASE,
        ))
        privileged_unrestricted = (
            public_external
            and func.name.lower() not in ({"constructor"} | contract_names)
            and owner_assignment
            and not guarded
            and privilege_state_write
        )
        privileged_transfer = (
            bool(re.search(r"\b(?:withdraw|destroy|selfdestruct|suicide|delegatecall|mint|burn|setowner|changeowner|transferownership)\b", text, re.IGNORECASE))
            and not guarded
            and func.name.lower() not in ({"constructor"} | contract_names)
            and bool(re.search(r"\b(?:owner|admin|authority|role|access|auth|whitelist)\b", contract.source, re.IGNORECASE))
        )
        caller_withdrawal = bool(re.search(r"\bmsg\.sender\s*\.\s*(?:transfer|send)\s*\(", text))
        if caller_withdrawal and func.name.lower() in {"withdraw", "withdrawbalance", "withdrawfunds", "cashout"}:
            privileged_transfer = False
        if func.name.lower() in {"burn", "burnfrom"} and not re.search(r"\b(?:onlyowner|onlyadmin|onlyrole)\b", flow_text, re.IGNORECASE):
            privileged_transfer = False
        indexed_state_write = bool(re.search(indexed_write_pattern, text))
        array_length_decrement = bool(re.search(array_pop_pattern, text))
        unguarded_indexed_write = public_external and not guarded and (indexed_state_write or array_length_decrement)

        if not (privileged_unrestricted or tx_origin or privileged_transfer or wrong_constructor or unguarded_indexed_write):
            continue

        evidence = []
        if tx_origin:
            evidence.append("authorization relies on tx.origin")
        if privileged_unrestricted:
            evidence.append("privileged role or owner assignment has no access restriction")
        if privileged_transfer:
            evidence.append("privileged operation lacks an owner or role guard")
        if wrong_constructor:
            evidence.append("public initializer may assign privileges without constructor semantics")
        if unguarded_indexed_write:
            evidence.append("public function permits an unguarded indexed state write or array-length decrement")

        findings.append(_build_finding(
            "AccessControl", "High", 3.8, 0.86,
            func.name, func.start_line, func.end_line, evidence,
        ))
    return findings


def detect_arithmetic(contract):
    findings = []
    loop_counter_names = {"i", "j", "k", "index", "idx", "counter", "length", "timestamp"}
    sensitive_state_names = {
        "balance", "balances", "count", "total", "supply", "reward", "debt", "deposit", "deposits",
        "shares", "share", "tokens", "amount", "value", "price", "score", "balanceof",
    }

    declared_state = set(re.findall(
        r"\b(?:uint|uint\d*|int|int\d*)\s+(?:public\s+|private\s+|internal\s+)?([A-Za-z_]\w*)",
        contract.source,
        re.IGNORECASE,
    ))
    pragma_match = re.search(r"pragma\s+solidity\s+([^;]+);", contract.source)
    version_match = re.search(r"(\d+)\.(\d+)\.(\d+)", pragma_match.group(1)) if pragma_match else None
    compiler_version = tuple(map(int, version_match.groups())) if version_match else None

    for func in contract.functions:
        text = _strip_comments(func.source).lower()
        signature = text.split("{", 1)[0]
        if re.search(r"\b(?:view|constant)\b", signature, re.IGNORECASE):
            continue
        if func.name.lower() in {"constructor"}:
            continue

        flow_text, _ = _modifier_flow(contract, func)
        if re.search(r"\b(?:only[_]?owner|onlyadmin|onlyrole|only[A-Za-z]*owner|hasrole\s*\()", flow_text, re.IGNORECASE):
            continue
        if re.search(r"if\s*\([^)]*(?:ownerindex|isowner|roles?|admins?)[^)]*\)\s*(?:\{\s*)?return\b", text, re.IGNORECASE):
            continue

        analysis_text = re.sub(
            r"[^;]*=\s*[^;]*\.(?:add|sub|mul|div)\s*\([^;]*;?",
            " ",
            text,
        )
        unchecked_blocks = []
        for unchecked_match in re.finditer(r"\bunchecked\s*\{", text):
            open_brace = text.find("{", unchecked_match.start(), unchecked_match.end())
            depth = 0
            close_brace = -1
            for position in range(open_brace, len(text)):
                if text[position] == "{":
                    depth += 1
                elif text[position] == "}":
                    depth -= 1
                    if depth == 0:
                        close_brace = position
                        break
            if close_brace >= 0:
                unchecked_blocks.append((unchecked_match.start(), close_brace + 1))
        arithmetic_is_checked_by_compiler = bool(compiler_version and compiler_version >= (0, 8, 0))
        if arithmetic_is_checked_by_compiler and not unchecked_blocks:
            continue
        if re.search(r"\.length\s*=\s*[A-Za-z_]\w*\s*\+\s*1\b", text):
            continue

        assignment = re.search(
            r"\b([A-Za-z_]\w*)(?:\s*\[[^\]]+\])?\s*(?:\+=|-=|\*=|/=)",
            analysis_text,
        )
        mapping_write = re.search(r"\b[A-Za-z_]\w*\s*\[[^\]]+\]\s*(?:=|\+=|-=|\*=|/=)", analysis_text)
        arithmetic_expression = re.search(r"\b[A-Za-z_]\w*\s*(?:\+|-|\*|/)\s*(?:[A-Za-z_]\w*|\d+)", analysis_text)

        if not (assignment or mapping_write or arithmetic_expression):
            continue

        arithmetic_operation = bool(re.search(r"(?:\+=|-=|\*=|/=|(?<![=<>!])\+|(?<![=<>!])-|\*|/)", analysis_text))
        if not arithmetic_operation:
            continue

        if arithmetic_is_checked_by_compiler:
            operation_spans = [
                m.span()
                for m in re.finditer(r"(?:\+=|-=|\*=|/=|(?<![=<>!])\+|(?<![=<>!])-|\*|/)", analysis_text)
            ]
            if not any(
                start <= operation_start <= end
                for start, end in unchecked_blocks
                for operation_start, _ in operation_spans
            ):
                continue

        target_match = re.search(r"\b([A-Za-z_]\w*)(?:\s*\[[^\]]+\])?\s*(?:=|\+=|-=|\*=|/=)", analysis_text)
        target = target_match.group(1).lower() if target_match else ""
        if target in loop_counter_names and re.search(r"\b(?:for|while)\s*\(", func.source, re.IGNORECASE):
            continue

        public_external = bool(re.search(r"\b(?:public|external)\b", func.source, re.IGNORECASE))
        parameter_text = ""
        parameter_match = re.search(r"function\s+[A-Za-z_]\w*\s*\(([^)]*)\)", func.source, re.IGNORECASE)
        if parameter_match:
            parameter_text = parameter_match.group(1)
        parameter_names = re.findall(r"(?:uint\d*|int\d*|address|bool|bytes\d*|string)\s+(?:memory\s+|calldata\s+|storage\s+)?([A-Za-z_]\w*)", parameter_text)
        attacker_input = bool(
            re.search(r"\b(?:msg\.value|msg\.sender|amount|value|input|num|quantity|price)\b", text)
            or any(re.search(r"\b" + re.escape(name.lower()) + r"\b", text) for name in parameter_names)
        )
        mapping_sensitive = bool(re.search(r"\b(?:balances?|count|total|supply|reward|debt|deposits?|shares?|tokens?)\s*\[", analysis_text))
        direct_sensitive = target in sensitive_state_names or target in {name.lower() for name in declared_state}

        external_call = bool(re.search(r"(?:\.call\s*\{|\.call\s*\(|\.send\s*\(|\.transfer\s*\(|call\.value)", text, re.IGNORECASE))
        ordinary_transfer = bool(re.search(r"\b(?:withdraw|withdrawfunds|sendto|transfer|refund)\b", func.name.lower()))

        if mapping_sensitive and not external_call and not ordinary_transfer:
            findings.append(_build_finding(
                "Arithmetic", "Medium", 3.0, 0.75,
                func.name, func.start_line, func.end_line,
                ["mapping state arithmetic is not protected by a recognized safe pattern"],
            ))
        elif public_external and attacker_input and (direct_sensitive or arithmetic_expression) and not external_call:
            if ordinary_transfer:
                continue
            findings.append(_build_finding(
                "Arithmetic", "Medium", 3.0, 0.75,
                func.name, func.start_line, func.end_line,
                ["public state arithmetic is not protected by a recognized safe pattern"],
            ))
    return findings


def detect_time_manipulation(contract):
    findings = []
    for func in contract.functions:
        text = _strip_comments(func.source).lower()
        time_source = r"(?:block\.timestamp|block\.number|blockhash\s*\(|\bnow\b)"
        derived_names = set(re.findall(
            r"\b(?:var|uint\w*|int\w*)\s+([a-z_]\w*)\s*=\s*[^;]*" + time_source,
            text,
        ))
        direct_random_expression = bool(re.search(time_source + r"[^;{}]{0,80}%", text))
        conditions = re.findall(r"\b(?:if|require|assert|while)\s*\(([^)]*)\)", text)
        decision_condition = any(
            (derived_names and any(re.search(r"\b" + re.escape(name) + r"\b", condition) for name in derived_names))
            or (direct_random_expression and re.search(time_source, condition))
            for condition in conditions
        )
        randomized = direct_random_expression or any(
            re.search(r"\b" + re.escape(name) + r"\b[^;{}]{0,80}%|%[^;{}]{0,80}\b" + re.escape(name) + r"\b", text)
            for name in derived_names
        )
        value_effect = bool(re.search(r"(?:\.send\s*\(|\.transfer\s*\(|\.call\s*(?:\{|\()|\b(?:winner|payout|prize)\s*=)", text))
        if decision_condition and randomized and value_effect:
            findings.append(_build_finding(
                "OracleRisk", "Medium", 2.9, 0.78,
                func.name, func.start_line, func.end_line,
                ["predictable block data affects a randomized winner or value-moving outcome"],
            ))
    return findings


def detect_external_calls(contract):
    findings = []
    for func in contract.functions:
        text = _strip_comments(func.source).lower()
        call_pattern = r"(?:\.send\s*\(|\.call\s*(?:\{|\(|\.value)|\.delegatecall\s*\(|\.callcode\s*\()"
        calls = list(re.finditer(call_pattern, text))
        if not calls:
            continue

        success_checked = False
        for call in calls:
            statement_start = max(
                text.rfind(";", 0, call.start()),
                text.rfind("{", 0, call.start()),
                text.rfind("}", 0, call.start()),
            ) + 1
            statement_ends = [position for position in (text.find(";", call.end()), text.find("}", call.end())) if position >= 0]
            statement_end = min(statement_ends) + 1 if statement_ends else len(text)
            statement = text[statement_start:statement_end]
            if re.match(r"\s*(?:require|assert)\s*\(", statement) and re.search(call_pattern, statement):
                success_checked = True
                break
            assignment = re.match(r"\s*(?:\([^;=]+\)|[A-Za-z_]\w*)\s*=\s*", statement)
            assigned_names = re.findall(r"\b([A-Za-z_]\w*)\b", assignment.group(0)) if assignment else []
            result_name = next((name for name in reversed(assigned_names) if name not in {"bool", "memory", "address"}), None)
            if result_name and re.search(
                r"\b(?:require|assert)\s*\(\s*!?\s*" + re.escape(result_name) + r"\b|"
                r"\bif\s*\(\s*!?\s*" + re.escape(result_name) + r"\b",
                text[statement_end:],
            ):
                success_checked = True
                break
        asset_impact = bool(re.search(r"\b(?:balance|balances|amount|value|payable|withdraw|deposit|reward|transfer)\b", text))

        if not success_checked and asset_impact:
            findings.append(_build_finding(
                "ExternalCall", "Medium", 2.8, 0.70,
                func.name, func.start_line, func.end_line,
                ["asset-bearing external call does not visibly validate success"],
            ))
    return findings


def detect_contract_vulnerabilities(contract):
    findings = []
    findings.extend(detect_reentrancy(contract))
    findings.extend(detect_access_control(contract))
    findings.extend(detect_arithmetic(contract))
    findings.extend(detect_time_manipulation(contract))
    findings.extend(detect_external_calls(contract))
    return findings
