import argparse
import hashlib
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path('/Users/ashishraha/AI Detector/src')))
from agentic_vuln_detector.parser import parse_contract
from agentic_vuln_detector.scanner import scan_contract
from agentic_vuln_detector.orchestrator import SecurityOrchestrator
from evaluation_split import GT_DIR, ROOT, load_split_index

INDEX_PATH = GT_DIR / 'smartbugs_subset_index.json'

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
    f1 = safe_ratio(2 * precision * recall, precision + recall)
    return {
        'tp': tp,
        'fp': fp,
        'fn': fn,
        'precision': round(precision, 4),
        'recall': round(recall, 4),
        'f1': round(f1, 4),
    }


def line_overlap(start_a, end_a, start_b, end_b):
    return max(0, min(end_a, end_b) - max(start_a, start_b) + 1)


def interval_contains_line(line_start, line_end, gt_lines):
    return any(line_start <= int(line) <= line_end for line in gt_lines)


def function_for_line(contract, line):
    for func in contract.functions:
        if func.start_line <= line <= func.end_line:
            return func.name
    return None


def enrich_ground_truth_entries(source, gt_entries):
    contract = parse_contract(source)
    enriched = []
    for gt in gt_entries:
        lines = [int(line) for line in gt.get('lines', [])]
        functions = sorted({name for name in (function_for_line(contract, line) for line in lines) if name})
        line_set = set(lines)
        enriched.append({
            **gt,
            'function': functions[0] if len(functions) == 1 else None,
            'function_candidates': functions,
            'status': gt.get('status', 'public_label'),
            'line_set': sorted(line_set),
        })
    return enriched


def deduplicate_findings(findings):
    unique = []
    seen = set()
    for finding in findings:
        key = (
            finding.get('type'),
            finding.get('function'),
            int(finding.get('line_start', 0)),
            int(finding.get('line_end', finding.get('line_start', 0))),
        )
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def match_score(finding, ground_truth):
    finding_category = CATEGORY_MAP.get(finding.get('type'), 'other')
    if finding_category != ground_truth['category']:
        return None

    f_start = int(finding.get('line_start', 0))
    f_end = int(finding.get('line_end', f_start))
    gt_lines = ground_truth['line_set']
    gt_start = min(gt_lines) if gt_lines else f_start
    gt_end = max(gt_lines) if gt_lines else f_end
    overlap = line_overlap(f_start, f_end, gt_start, gt_end)
    line_distance = 0 if overlap else min(
        abs(f_start - int(line)) if f_start > int(line) else abs(int(line) - f_end)
        for line in gt_lines
    ) if gt_lines else 10**9
    if line_distance > 1:
        return None

    return 100 + (20 + overlap if overlap else 1)


def one_to_one_matches(findings, ground_truth_entries):
    candidates = []
    for finding_index, finding in enumerate(findings):
        for gt_index, gt in enumerate(ground_truth_entries):
            score = match_score(finding, gt)
            if score is not None:
                candidates.append((score, finding_index, gt_index))

    candidates.sort(reverse=True)
    matched_findings = set()
    matched_ground_truth = set()
    matches = []
    for score, finding_index, gt_index in candidates:
        if finding_index in matched_findings or gt_index in matched_ground_truth:
            continue
        matched_findings.add(finding_index)
        matched_ground_truth.add(gt_index)
        matches.append((finding_index, gt_index, score))
    return matches, matched_findings, matched_ground_truth


def bootstrap_contract_metrics(records, seed=20261201, iterations=1000):
    if not records:
        return {}
    rng = random.Random(seed)
    samples = {name: [] for name in ('precision', 'recall', 'f1')}

    for _ in range(iterations):
        aggregate = {'tp': 0, 'fp': 0, 'fn': 0}
        for _ in range(len(records)):
            record = rng.choice(records)
            aggregate['tp'] += record['tp']
            aggregate['fp'] += record['fp']
            aggregate['fn'] += record['fn']
        result = metrics(aggregate['tp'], aggregate['fp'], aggregate['fn'])
        for name in samples:
            samples[name].append(result[name])

    intervals = {}
    for name, values in samples.items():
        values.sort()
        intervals[name] = {
            'lower': round(values[int(0.025 * (len(values) - 1))], 4),
            'upper': round(values[int(0.975 * (len(values) - 1))], 4),
        }
    return intervals


def corpus_fold(path, folds=5):
    digest = hashlib.sha256(path.encode('utf-8')).digest()
    return int.from_bytes(digest[:4], 'big') % folds


def evaluate(split='development', final_evaluation=False):
    if not INDEX_PATH.exists():
        raise FileNotFoundError(f'Missing public ground-truth index: {INDEX_PATH}')

    index = load_split_index(split, final_evaluation=final_evaluation)
    output_path = GT_DIR / f'framework_{split}_evaluation.json'
    deterministic_orchestrator = SecurityOrchestrator()
    deterministic_orchestrator.agents = [
        agent for agent in deterministic_orchestrator.agents
        if getattr(agent, 'name', '') != 'reasoner'
    ]
    tp = fp = fn = 0
    per_category = {}
    records = []
    missing_sources = []

    for item in index:
        source_path = GT_DIR / item['path']
        if not source_path.exists():
            missing_sources.append(item['path'])
            continue

        source = source_path.read_text(encoding='utf-8')
        result = deterministic_orchestrator.run(source)
        findings = deduplicate_findings(result.get('findings', []))
        ground_truth = enrich_ground_truth_entries(source, item['vulnerabilities'])

        matches, matched_findings, matched_ground_truth = one_to_one_matches(findings, ground_truth)
        contract_tp = len(matches)
        contract_fp = len(findings) - len(matched_findings)
        contract_fn = len(ground_truth) - len(matched_ground_truth)

        match_details = []
        for finding_index, gt_index, score in matches:
            finding = findings[finding_index]
            gt = ground_truth[gt_index]
            category = gt['category']
            per_category.setdefault(category, {'tp': 0, 'fp': 0, 'fn': 0})
            per_category[category]['tp'] += 1
            match_details.append({
                'finding_index': finding_index,
                'ground_truth_index': gt_index,
                'category': category,
                'match_score': score,
            })

        for finding_index, finding in enumerate(findings):
            if finding_index not in matched_findings:
                category = CATEGORY_MAP.get(finding.get('type'), 'other')
                per_category.setdefault(category, {'tp': 0, 'fp': 0, 'fn': 0})
                per_category[category]['fp'] += 1

        for gt_index, gt in enumerate(ground_truth):
            if gt_index not in matched_ground_truth:
                category = gt['category']
                per_category.setdefault(category, {'tp': 0, 'fp': 0, 'fn': 0})
                per_category[category]['fn'] += 1

        tp += contract_tp
        fp += contract_fp
        fn += contract_fn
        records.append({
            'name': item['name'],
            'path': item['path'],
            'corpus_fold': corpus_fold(item['path']),
            'ground_truth': ground_truth,
            'framework_findings': findings,
            'matches': match_details,
            'tp': contract_tp,
            'fp': contract_fp,
            'fn': contract_fn,
        })

    per_category = {
        category: metrics(counts['tp'], counts['fp'], counts['fn'])
        for category, counts in sorted(per_category.items())
    }
    overall = metrics(tp, fp, fn)
    development_hash_folds = {}
    for fold in range(5):
        fold_records = [record for record in records if record['corpus_fold'] == fold]
        fold_tp = sum(record['tp'] for record in fold_records)
        fold_fp = sum(record['fp'] for record in fold_records)
        fold_fn = sum(record['fn'] for record in fold_records)
        development_hash_folds[str(fold)] = {
            'development_contracts': len(fold_records),
            **metrics(fold_tp, fold_fp, fold_fn),
        }

    corpus_bytes = INDEX_PATH.read_bytes()
    summary = {
        'dataset': 'SmartBugs Curated subset',
        'evaluation_method': 'category + source-line overlap (±1 line) + one-to-one matching',
        'evaluator_version': '3.0',
        'evaluated_at': datetime.now(timezone.utc).isoformat(),
        'corpus_sha256': hashlib.sha256(corpus_bytes).hexdigest(),
        'contracts_evaluated': len(records),
        'missing_sources': missing_sources,
        'bootstrap_iterations': 1000,
        'bootstrap_seed': 20261201,
        'bootstrap_confidence_intervals': bootstrap_contract_metrics(records),
        'per_category': per_category,
        **overall,
        'development_hash_folds': development_hash_folds,
        'records': records,
    }
    summary['evaluation_split'] = split
    output_path.write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(json.dumps({key: value for key, value in summary.items() if key != 'records'}, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--split', choices=('development', 'heldout', 'all'), default='development')
    parser.add_argument('--final-evaluation', action='store_true')
    args = parser.parse_args()
    evaluate(args.split, final_evaluation=args.final_evaluation)
