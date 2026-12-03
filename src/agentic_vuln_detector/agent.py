def validate_findings(findings):
    seen = set()
    validated = []

    for item in findings:
        key = (item.type, item.function, item.line_start, item.line_end)
        if key in seen:
            continue

        confidence = float(getattr(item, "confidence", 0.0))
        evidence = getattr(item, "evidence", []) or []
        if confidence < 0.60:
            continue

        exploitable_types = {"Reentrancy", "AccessControl", "Arithmetic", "ExternalCall", "OracleRisk"}
        if item.type in exploitable_types and not evidence:
            continue

        seen.add(key)
        validated.append(item)

    return validated
