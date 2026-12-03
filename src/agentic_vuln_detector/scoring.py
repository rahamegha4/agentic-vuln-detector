SEVERITY_WEIGHT = {
    "Critical": 5.0,
    "High": 4.0,
    "Medium": 3.0,
    "Low": 2.0,
}


def score_findings(findings):
    scored = []
    for finding in findings:
        weight = SEVERITY_WEIGHT.get(finding.severity, 2.0)
        confidence = finding.confidence
        evidence_factor = 1.0 if len(finding.evidence) >= 1 else 0.5
        adjusted_score = weight * confidence * evidence_factor
        finding.score = round(adjusted_score, 2)
        scored.append(finding)
    return scored
