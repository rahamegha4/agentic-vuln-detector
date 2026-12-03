import re

from .models import Finding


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
    for func in contract.functions:
        text = func.source.lower()
        if ".call{value" in text or ".call(" in text or "call.value" in text:
            if "balances" in text or "balance" in text or "-= amount" in text or "-= value" in text:
                evidence = []
                if ".call{value" in text or "call.value" in text:
                    evidence.append("low-level call with value transfer")
                if "-= " in text or "balances" in text:
                    evidence.append("state update occurs after external call")
                findings.append(_build_finding("Reentrancy", "Critical", 4.8, 0.92, func.name, func.start_line, func.end_line, evidence))
    return findings


def detect_access_control(contract):
    findings = []
    contract_name = contract.contract_name.lower()

    owner_guard = re.compile(
        r"(?:only[_]?owner|onlyadmin|onlyrole|only[A-Za-z]*owner|hasrole\s*\(|authorized\s*\(|auth\s*\()",
        re.IGNORECASE,
    )
    owner_require = re.compile(
        r"(?:require\s*\(\s*msg\.sender\s*==\s*owner\s*\)|"
        r"require\s*\(\s*owner\s*==\s*msg\.sender\s*\)|"
        r"require\s*\([^;]*(?:roles?|admins?|whitelist)[^;]*\)|"
        r"(?:roles?|admins?)\s*\[\s*msg\.sender\s*\])",
        re.IGNORECASE,
    )

    for func in contract.functions:
        text = func.source.lower()
        if re.search(r"\b(?:internal|private)\b", func.source, re.IGNORECASE):
            continue

        privileged_keywords = (
            "owner", "setowner", "changeowner", "transferownership",
            "withdraw", "selfdestruct", "delegatecall", "mint", "burn",
            "initialize", "init", "admin", "role",
        )
        sensitive = any(keyword in text for keyword in privileged_keywords)
        if not sensitive:
            continue

        flow_text, role_calls = _modifier_flow(contract, func)
        guarded = bool(owner_guard.search(flow_text)) or bool(owner_require.search(flow_text))
        owner_assignment = bool(re.search(r"\b(?:owner|admin|authority|role)\s*(?:=|\[[^\]]+\]\s*=)", func.source, re.IGNORECASE))
        tx_origin = bool(re.search(r"\btx\.origin\b", func.source, re.IGNORECASE))
        public_external = bool(re.search(r"\b(?:public|external)\b", func.source, re.IGNORECASE))

        wrong_constructor = (
            func.name.lower() not in {"constructor", contract_name}
            and owner_assignment
            and public_external
            and func.name.lower() not in {"withdraw", "setowner", "changeowner", "transferownership"}
        )

        privilege_state_write = bool(re.search(
            r"\b(?:owner|admin|role|authority|whitelist|minter|pauser|blacklist)\b",
            func.source,
            re.IGNORECASE,
        ))
        privileged_unrestricted = (
            public_external
            and owner_assignment
            and not guarded
            and privilege_state_write
        )
        privileged_transfer = (
            bool(re.search(r"\b(?:withdraw|destroy|selfdestruct|suicide|delegatecall|mint|burn|setowner|changeowner|transferownership)\b", func.source, re.IGNORECASE))
            and not guarded
            and func.name.lower() not in {"constructor", contract_name}
            and bool(re.search(r"\b(?:owner|admin|authority|role|access|auth|whitelist)\b", contract.source, re.IGNORECASE))
        )

        if not (privileged_unrestricted or tx_origin or privileged_transfer or wrong_constructor):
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

    for func in contract.functions:
        text = func.source.lower()
        if "safe" in text or " view " in text or " pure " in text:
            continue
        if re.search(r"\b(?:for|while)\s*\(", func.source, re.IGNORECASE):
            continue
        if func.name.lower() in {"constructor"}:
            continue

        assignment = re.search(
            r"\b([A-Za-z_]\w*)(?:\s*\[[^\]]+\])?\s*(?:\+=|-=|\*=|/=)",
            text,
        )
        mapping_write = re.search(r"\b[A-Za-z_]\w*\s*\[[^\]]+\]\s*(?:=|\+=|-=|\*=|/=)", text)
        arithmetic_expression = re.search(r"\b[A-Za-z_]\w*\s*(?:\+|-|\*|/)\s*(?:[A-Za-z_]\w*|\d+)", text)

        if not (assignment or mapping_write or arithmetic_expression):
            continue

        target_match = re.search(r"\b([A-Za-z_]\w*)(?:\s*\[[^\]]+\])?\s*(?:=|\+=|-=|\*=|/=)", text)
        target = target_match.group(1).lower() if target_match else ""
        if target in loop_counter_names:
            continue

        public_external = bool(re.search(r"\b(?:public|external)\b", func.source, re.IGNORECASE))
        attacker_input = bool(re.search(r"\b(?:msg\.value|msg\.sender|amount|value|input|num|quantity|price)\b", text))
        mapping_sensitive = bool(re.search(r"\b(?:balances?|count|total|supply|reward|debt|deposits?|shares?|tokens?)\s*\[", text))
        direct_sensitive = target in sensitive_state_names or target in {name.lower() for name in declared_state}

        external_call = bool(re.search(r"(?:\.call\s*\{|\.call\s*\(|\.send\s*\(|\.transfer\s*\(|call\.value)", func.source, re.IGNORECASE))
        ordinary_transfer = bool(re.search(r"\b(?:withdraw|withdrawfunds|sendto|transfer|refund)\b", func.name.lower()))

        if mapping_sensitive and not external_call and not ordinary_transfer:
            findings.append(_build_finding(
                "Arithmetic", "Medium", 3.0, 0.75,
                func.name, func.start_line, func.end_line,
                ["mapping state arithmetic is not protected by a recognized safe pattern"],
            ))
        elif public_external and attacker_input and direct_sensitive and not external_call:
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
        text = func.source.lower()
        time_source = bool(re.search(r"(?:block\.timestamp|block\.number|blockhash|\bnow\b)", func.source, re.IGNORECASE))
        weak_randomness = bool(re.search(r"(?:%\s*[0-9]+|random|lottery|winner)", func.source, re.IGNORECASE))
        payout_decision = bool(re.search(r"(?:jackpot|lottery|winner|payout|bet|roulette)", func.source, re.IGNORECASE))

        if time_source and (weak_randomness or payout_decision):
            evidence = ["block-derived value influences an asset or time-dependent state decision"]
            if weak_randomness:
                evidence.append("predictable block data may weaken randomness or winner selection")
            findings.append(_build_finding(
                "OracleRisk", "Medium", 2.9, 0.78,
                func.name, func.start_line, func.end_line, evidence,
            ))
    return findings


def detect_external_calls(contract):
    findings = []
    for func in contract.functions:
        text = func.source.lower()
        call = any(token in text for token in [".call(", "call{value", "call.value"])
        if not call:
            continue

        success_checked = bool(re.search(
            r"(?:require\s*\(\s*(?:success|ok|sent)|"
            r"if\s*\(\s*!(?:success|ok|sent)|"
            r"(?:bool\s*)?(?:success|ok|sent)\s*=\s*[^;]*\.call|"
            r"(?:bool\s*)?\([^)]*(?:success|ok|sent)[^)]*\)\s*=\s*[^;]*\.call)",
            text,
            re.IGNORECASE,
        ))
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
