import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path('/Users/ashishraha/AI Detector/src')))

from agentic_vuln_detector.detectors import detect_contract_vulnerabilities
from agentic_vuln_detector.parser import parse_contract
from agentic_vuln_detector.agent import validate_findings
from agentic_vuln_detector.reasoning import LLMReasoner

ROOT = Path('/Users/ashishraha/AI Detector')
GT_DIR = ROOT / 'ground_truth'
INDEX_PATH = GT_DIR / 'smartbugs_subset_index.json'
OUTPUT_PATH = GT_DIR / 'ablation_evaluation.json'

CATEGORY_MAP = {
    'Reentrancy': 'reentrancy',
    'AccessControl': 'access_control',
    'Arithmetic': 'arithmetic',
    'ExternalCall': 'unchecked_low_level_calls',
    'OracleRisk': 'time_manipulation',
}


def safe_ratio(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def metrics(tp, fp, fn):
    precision = safe_ratio(tp, tp + fp)
    recall = safe_ratio(tp, tp + fn)
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        'tp': tp,
        'fp': fp,
        'fn': fn,
        'precision': round(precision, 4),
        'recall': round(recall, 4),
        'f1': round(f1, 4),
    }


def deduplicate(findings):
    unique = []
    seen = set()
    for finding in findings:
        key = (finding.type, finding.function, finding.line_start, finding.line_end)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def match_findings(findings, gt_entries, source):
    contract = parse_contract(source)

    gt_enriched = []
    for gt_index, gt in enumerate(gt_entries):
        gt_lines = [int(line) for line in gt.get('lines', [])]
        functions = []
        for line in gt_lines:
            for func in contract.functions:
                if func.start_line <= line <= func.end_line:
                    functions.append(func.name)
                    break
        gt_enriched.append({
            'index': gt_index,
            'category': gt['category'],
            'lines': gt_lines,
            'functions': sorted(set(functions)),
        })

    candidates = []
    for finding_index, finding in enumerate(findings):
        finding_category = CATEGORY_MAP.get(finding.type, 'other')
        for gt in gt_enriched:
            if finding_category != gt['category']:
                continue

            finding_function = finding.function
            gt_function_match = bool(gt['functions'] and finding_function in gt['functions'])

            overlap = 0
            for gt_line in gt['lines']:
                if finding.line_start <= gt_line <= finding.line_end:
                    overlap = max(overlap, 1)

            if overlap or gt_function_match:
                score = 100 + (50 if gt_function_match else 0) + (20 if overlap else 0)
                candidates.append((score, finding_index, gt['index']))

    candidates.sort(reverse=True)
    matched_findings = set()
    matched_gt = set()
    for _, finding_index, gt_index in candidates:
        if finding_index in matched_findings or gt_index in matched_gt:
            continue
        matched_findings.add(finding_index)
        matched_gt.add(gt_index)

    tp = len(matched_findings)
    fp = len(findings) - tp
    fn = len(gt_enriched) - len(matched_gt)
    return tp, fp, fn


def run_stage(index, stage):
    tp = fp = fn = 0
    finding_counts = []
    elapsed_seconds = 0.0
    llm_calls = 0
    fallback_calls = 0

    for item in index:
        source_path = GT_DIR / item['path']
        if not source_path.exists():
            continue

        source = source_path.read_text(encoding='utf-8')
        contract = parse_contract(source)

        started = time.perf_counter()
        findings = detect_contract_vulnerabilities(contract)
        findings = deduplicate(findings)

        if stage in {'agent_validation', 'agent_validation_llm'}:
            findings = validate_findings(findings)

        if stage == 'agent_validation_llm':
            reasoner = LLMReasoner()
            for finding in findings:
                llm_calls += 1
                reasoning = reasoner.generate_reasoning({
                    'type': finding.type,
                    'severity': finding.severity,
                    'function': finding.function,
                    'evidence': finding.evidence,
                })
                finding.reasoning = reasoning
                if not reasoner.api_key:
                    fallback_calls += 1

        elapsed_seconds += time.perf_counter() - started
        finding_counts.append(len(findings))

        contract_tp, contract_fp, contract_fn = match_findings(
            findings,
            item['vulnerabilities'],
            source,
        )
        tp += contract_tp
        fp += contract_fp
        fn += contract_fn

    return {
        'stage': stage,
        'contracts_evaluated': len(finding_counts),
        'finding_count': sum(finding_counts),
        'mean_findings_per_contract': round(safe_ratio(sum(finding_counts), len(finding_counts)), 4),
        'elapsed_seconds': round(elapsed_seconds, 4),
        'llm_calls': llm_calls,
        'fallback_calls': fallback_calls,
        **metrics(tp, fp, fn),
    }


def evaluate():
    index = json.loads(INDEX_PATH.read_text(encoding='utf-8'))

    stages = {
        'deterministic_without_validation': 'Deterministic detection without agent validation',
        'agent_validation': 'Detection with agent-based validation',
        'agent_validation_llm': 'Detection with agent validation and LLM-assisted reasoning',
    }

    results = []
    for stage, label in stages.items():
        result = run_stage(index, stage)
        result['label'] = label
        results.append(result)

    summary = {
        'dataset': 'SmartBugs Curated subset',
        'evaluation_unit': 'one-to-one finding and ground-truth label match',
        'note': 'LLM reasoning is ablated independently of matching: it enriches findings but does not alter detector labels.',
        'stages': results,
    }
    OUTPUT_PATH.write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    evaluate()
