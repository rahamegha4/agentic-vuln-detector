import itertools
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "ground_truth" / "evigate_repeatability_development.json"


def test_repeatability_artifact_has_nine_runs_and_all_84_three_run_groups():
    data = json.loads(ARTIFACT.read_text(encoding="utf-8"))

    assert data["invocation_count"] == 9
    assert data["three_invocation_groups"] == 84
    assert len(list(itertools.combinations(range(9), 3))) == 84
    assert len(data["per_group"]) == 84
    assert len(data["individual_invocation_metrics"]) == 9


def test_repeatability_summary_is_consistent():
    data = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    groups = data["three_invocation_group_metrics"]

    assert 0.0 <= groups["exact_contract_agreement"]["mean"] <= 1.0
    assert 0.0 <= groups["pairwise_jaccard"]["mean"] <= 1.0
    assert 0.0 <= groups["three_set_jaccard"]["mean"] <= 1.0
    assert 0.0 <= groups["hybrid_consensus_f1"]["mean"] <= 1.0
    assert groups["count"] == 84
