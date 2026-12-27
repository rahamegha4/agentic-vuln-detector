from ground_truth.explanation_grounding_audit import (
    category_is_named,
    contract_identifiers,
    explanation_checks,
    mentions_nearby_line,
    remediation_matches_category,
)


def test_grounding_checks_accept_correct_function_line_category_and_remediation():
    case = {
        "function": "withdraw",
        "category": "Reentrancy",
        "line_start": 10,
        "line_end": 12,
    }
    explanation = {
        "summary": "Reentrancy in function withdraw may re-enter at line 13.",
        "exploit_scenario": "An external callback re-enters withdraw.",
        "recommendation": "Apply checks-effects-interactions and a reentrancy guard.",
    }
    identifiers = contract_identifiers("contract Bank { function withdraw(uint amount) public {} }")

    checks = explanation_checks(case, explanation, identifiers)

    assert checks["correct_function_named"]
    assert checks["correct_or_nearby_line_cited"]
    assert checks["correct_category_named"]
    assert checks["no_nonexistent_function_or_variable_named"]
    assert checks["remediation_matches_category"]


def test_grounding_checks_reject_wrong_line_category_and_nonexistent_identifier():
    case = {
        "function": "withdraw",
        "category": "Reentrancy",
        "line_start": 10,
        "line_end": 12,
    }
    explanation = {
        "summary": "Arithmetic bug in withdraw at line 40 calls ghostDrain().",
        "exploit_scenario": "A nonexistentVariable controls the amount.",
        "recommendation": "Validate input lengths.",
    }
    identifiers = contract_identifiers("contract Bank { function withdraw(uint amount) public {} }")

    checks = explanation_checks(case, explanation, identifiers)

    assert checks["correct_function_named"]
    assert not checks["correct_or_nearby_line_cited"]
    assert not checks["correct_category_named"]
    assert not checks["no_nonexistent_function_or_variable_named"]
    assert checks["nonexistent_code_identifiers"] == ["ghostDrain", "nonexistentVariable"]
    assert not checks["remediation_matches_category"]


def test_grounding_helpers_recognize_categories_and_nearby_lines():
    explanation = {"summary": "Unchecked low-level call at L21", "exploit_scenario": "", "recommendation": "Check call success."}
    assert category_is_named(explanation, "ExternalCall")
    assert mentions_nearby_line(explanation, 20, 20)
    assert remediation_matches_category(explanation, "ExternalCall")


def test_contract_identifier_extraction_ignores_comments_and_string_literals():
    identifiers = contract_identifiers(
        'contract Bank { function withdraw(uint amount) public { string memory note = "ghostName"; } // fakeFunction()\n}'
    )
    assert "withdraw" in identifiers
    assert "amount" in identifiers
    assert "ghostName" not in identifiers
    assert "fakeFunction" not in identifiers