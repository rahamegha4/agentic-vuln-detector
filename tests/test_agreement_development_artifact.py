import json
from pathlib import Path

import pytest

from agentic_vuln_detector.agents.agreement import LLMAgreementAgent
from agentic_vuln_detector.agents.base import AgentContext
from agentic_vuln_detector.models import Finding

ROOT = Path(__file__).resolve().parents[1]
GT = ROOT / "ground_truth"
FRAMEWORK_PATH = GT / "framework_development_evaluation.json"
LLM_PATH = GT / "llm_only_development_clean.json"
SCORED_PATH = GT / "development_hybrid_majority_evaluation.json"


def _finding(row):
    fields = {key: value for key, value in row.items() if key in Finding.__dataclass_fields__}
    return Finding(**fields)


class _SavedRuns:
    def __init__(self, rows):
        self.rows = iter(rows)

    def detect_findings(self, source):
        return next(self.rows)


def test_runtime_agreement_matches_saved_development_hybrid_scoring_artifact():
    for path in (FRAMEWORK_PATH, LLM_PATH, SCORED_PATH):
        if not path.exists():
            pytest.skip(f"saved development artifact not available: {path.name}")

    framework = json.loads(FRAMEWORK_PATH.read_text(encoding="utf-8"))
    llm_doc = json.loads(LLM_PATH.read_text(encoding="utf-8"))
    scored = json.loads(SCORED_PATH.read_text(encoding="utf-8"))
    llm_by_run = [{row["path"]: row for row in run["records"]} for run in llm_doc["runs"]]
    expected_by_path = {row["path"]: row["findings"] for row in scored["records"]}

    assert len(llm_by_run) == 3
    assert set(expected_by_path) == {row["path"] for row in framework["records"]}

    for record in framework["records"]:
        path = record["path"]
        run_responses = [
            (llm_by_run[index][path].get("findings", []), llm_by_run[index][path].get("status") == "ok")
            for index in range(3)
        ]
        deterministic = [_finding(row) for row in record["framework_findings"]]
        context = AgentContext(
            contract_source=(GT / path).read_text(encoding="utf-8"),
            findings=deterministic,
        )

        actual = LLMAgreementAgent(reasoner=_SavedRuns(run_responses)).run(context)
        actual_findings = [finding.to_dict() for finding in actual.findings]
        assert actual_findings == expected_by_path[path], path
