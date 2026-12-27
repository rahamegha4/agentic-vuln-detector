import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "ground_truth" / "evigate_repeatability_exact.json"


def test_group_123_has_exact_saved_parity():
    data = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    assert data["group_123_parity"] == {
        "group": [1, 2, 3],
        "f1": 0.5767,
        "precision": 0.7121,
        "alerts": 66,
        "tp": 47,
        "fp": 19,
        "fn": 50,
    }


def test_exact_repeatability_summary_is_consistent():
    data = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    summary = data["all_84_groups"]

    assert summary["count"] == 84
    assert summary["min_max"]["alerts"][0] == 63
    assert summary["min_max"]["alerts"][1] == 77
    assert 0.0 <= summary["f1"]["mean"] <= 1.0
    assert 0.0 <= summary["precision"]["mean"] <= 1.0


def test_finding_agreement_is_all_three_over_any():
    data = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    agreement = data["llm_finding_agreement_all9"]

    assert agreement["findings_in_all"] == 31
    assert agreement["findings_in_any"] == 291
    assert agreement["fraction"] == round(31 / 291, 6)
