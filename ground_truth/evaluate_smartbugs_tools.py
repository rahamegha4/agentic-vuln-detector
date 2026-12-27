import json
import argparse
import re
import shutil
import subprocess
import time
import random
from pathlib import Path
from evaluation_split import load_split_index

ROOT = Path('/Users/ashishraha/AI Detector')
GT_DIR = ROOT / 'ground_truth'
INDEX_PATH = GT_DIR / 'smartbugs_subset_index.json'
OUT_DIR = ROOT / 'repeated_benchmark' / 'smartbugs_tools'
OUT_DIR.mkdir(parents=True, exist_ok=True)
SOLCX = Path.home() / '.solcx'

SLITHER_CATEGORY_MAP = {
    'reentrancy': 'reentrancy',
    'reentrancy-benign': 'reentrancy',
    'reentrancy-eth': 'reentrancy',
    'reentrancy-no-eth': 'reentrancy',
    'reentrancy-events': 'reentrancy',
    'unchecked-low-level-calls': 'unchecked_low_level_calls',
    'low-level-calls': 'unchecked_low_level_calls',
    'unused-return': 'unchecked_low_level_calls',
    'unchecked-send': 'unchecked_low_level_calls',
    'unchecked-transfer': 'unchecked_low_level_calls',
    'arbitrary-send': 'access_control',
    'arbitrary-send-erc20': 'access_control',
    'controlled-delegatecall': 'access_control',
    'suicidal': 'access_control',
    'tx-origin': 'access_control',
    'unprotected-upgrade': 'access_control',
    'locked-ether': 'arithmetic',
    'divide-before-multiply': 'arithmetic',
    'incorrect-shift': 'arithmetic',
    'timestamp': 'time_manipulation',
    'weak-prng': 'time_manipulation',
}

MYTHRIL_CATEGORY_MAP = {
    'SWC-107': 'reentrancy',
    'Reentrancy': 'reentrancy',
    'External Call To User-Supplied Address': 'reentrancy',
    'State access after external call': 'reentrancy',
    'SWC-101': 'arithmetic',
    'Integer Overflow': 'arithmetic',
    'Integer Underflow': 'arithmetic',
    'Integer Overflow or Underflow': 'arithmetic',
    'SWC-104': 'unchecked_low_level_calls',
    'Unchecked Call Return Value': 'unchecked_low_level_calls',
    'Return value is not checked': 'unchecked_low_level_calls',
    'SWC-105': 'access_control',
    'Unprotected Ether Withdrawal': 'access_control',
    'Ether Thief': 'access_control',
    'SWC-106': 'access_control',
    'Unprotected SELFDESTRUCT': 'access_control',
    'Selfdestruct': 'access_control',
    'SWC-115': 'access_control',
    'Authorization through tx.origin': 'access_control',
    'TxOrigin': 'access_control',
    'SWC-116': 'time_manipulation',
    'Timestamp Dependency': 'time_manipulation',
}


def safe_ratio(n, d):
    return n / d if d else 0.0


def metrics(tp, fp, fn):
    precision = safe_ratio(tp, tp + fp)
    recall = safe_ratio(tp, tp + fn)
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {'tp': tp, 'fp': fp, 'fn': fn, 'precision': round(precision, 4), 'recall': round(recall, 4), 'f1': round(f1, 4)}


def bootstrap_contract_metrics(records, seed=20261220, iterations=1000):
    if not records:
        return {}
    rng = random.Random(seed)
    values = {name: [] for name in ('precision', 'recall', 'f1')}
    for _ in range(iterations):
        sample = [rng.choice(records) for _ in range(len(records))]
        result = metrics(sum(r.get('tp', 0) for r in sample), sum(r.get('fp', 0) for r in sample), sum(r.get('fn', 0) for r in sample))
        for key in values:
            values[key].append(result[key])
    output = {}
    for key, observations in values.items():
        observations.sort()
        output[key] = {
            'lower': observations[int(0.025 * (iterations - 1))],
            'upper': observations[int(0.975 * (iterations - 1))],
        }
    return output


def paired_framework_slither_test(framework_records, slither_records, seed=20261220, iterations=2000):
    slither_by_name = {record['name']: record for record in slither_records}
    pairs = []
    for framework_record in framework_records:
        slither_record = slither_by_name.get(framework_record['name'])
        if slither_record is not None:
            pairs.append((framework_record, slither_record))
    if not pairs:
        return {}

    rng = random.Random(seed)
    differences = []
    for _ in range(iterations):
        sample = [rng.choice(pairs) for _ in range(len(pairs))]
        f_tp = sum(f.get('tp', 0) for f, _ in sample)
        f_fp = sum(f.get('fp', 0) for f, _ in sample)
        f_fn = sum(f.get('fn', 0) for f, _ in sample)
        s_tp = sum(s.get('tp', 0) for _, s in sample)
        s_fp = sum(s.get('fp', 0) for _, s in sample)
        s_fn = sum(s.get('fn', 0) for _, s in sample)
        differences.append(metrics(f_tp, f_fp, f_fn)['f1'] - metrics(s_tp, s_fp, s_fn)['f1'])
    differences.sort()

    f_only = s_only = 0
    for framework_record, slither_record in pairs:
        f_correct = framework_record.get('tp', 0) > 0
        s_correct = slither_record.get('tp', 0) > 0
        if f_correct and not s_correct:
            f_only += 1
        elif s_correct and not f_correct:
            s_only += 1
    discordant = f_only + s_only
    if discordant == 0:
        p_value = 1.0
    else:
        tail = sum(__import__('math').comb(discordant, k) for k in range(min(f_only, s_only) + 1)) / (2 ** discordant)
        p_value = min(1.0, 2 * tail)
    observed_f = metrics(sum(f.get('tp', 0) for f, _ in pairs), sum(f.get('fp', 0) for f, _ in pairs), sum(f.get('fn', 0) for f, _ in pairs))['f1']
    observed_s = metrics(sum(s.get('tp', 0) for _, s in pairs), sum(s.get('fp', 0) for _, s in pairs), sum(s.get('fn', 0) for _, s in pairs))['f1']
    return {
        'paired_contracts': len(pairs),
        'framework_f1': observed_f,
        'slither_f1': observed_s,
        'f1_difference_framework_minus_slither': round(observed_f - observed_s, 4),
        'paired_bootstrap_seed': seed,
        'paired_bootstrap_iterations': iterations,
        'f1_difference_95_percent_ci': {
            'lower': differences[int(0.025 * (iterations - 1))],
            'upper': differences[int(0.975 * (iterations - 1))],
        },
        'mcnemar_correct_detection_by_contract': {
            'framework_only': f_only,
            'slither_only': s_only,
            'exact_two_sided_p_value': round(p_value, 6),
            'note': 'A contract is considered correct-detected for this paired test if it has at least one matched true positive.',
        },
    }


def detect_compiler(source):
    match = re.search(r'pragma\s+solidity\s+([^;]+);', source)
    if not match:
        return None
    pragma = match.group(1).strip()
    exact = re.findall(r'=\s*([0-9]+\.[0-9]+\.[0-9]+)', pragma)
    if exact:
        return exact[0]
    caret = re.search(r'\^\s*([0-9]+\.[0-9]+\.[0-9]+)', pragma)
    if caret:
        return caret.group(1)
    plain = re.search(r'([0-9]+\.[0-9]+\.[0-9]+)', pragma)
    if plain:
        return plain.group(1)
    return None


def nearest_compiler(version):
    if not version:
        return None
    wanted = tuple(int(x) for x in version.split('.'))
    available = []
    for path in SOLCX.glob('solc-v*'):
        text = path.name.replace('solc-v', '')
        if re.fullmatch(r'\d+\.\d+\.\d+', text):
            available.append((tuple(int(x) for x in text.split('.')), text, path))
    if not available:
        return None
    same_major_minor = [item for item in available if item[0][:2] == wanted[:2]]
    pool = same_major_minor or available
    _, text, path = min(pool, key=lambda item: abs((item[0][0]-wanted[0])*10000 + (item[0][1]-wanted[1])*100 + item[0][2]-wanted[2]))
    return path


def source_lines(source, source_mapping):
    start = source_mapping.get('start') if isinstance(source_mapping, dict) else None
    length = source_mapping.get('length') if isinstance(source_mapping, dict) else None
    if not isinstance(start, int):
        return []
    end = start + (length or 0)
    line_start = source.count('\n', 0, start) + 1
    line_end = source.count('\n', 0, end) + 1
    return list(range(line_start, line_end + 1))


def slither_check_category(check):
    check = (check or '').lower()
    for prefix, category in SLITHER_CATEGORY_MAP.items():
        if check == prefix or check.startswith(prefix + '-') or prefix in check:
            return category
    return None


def mythril_issue_category(issue):
    swc = str(issue.get('swc-id') or issue.get('swcID') or '')
    title = str(issue.get('title') or issue.get('type') or '')
    return MYTHRIL_CATEGORY_MAP.get(swc) or MYTHRIL_CATEGORY_MAP.get(title)


def lines_match(finding_lines, gt_lines, tolerance=1):
    if set(finding_lines).intersection(set(gt_lines)):
        return True
    return any(abs(int(finding_line) - int(gt_line)) <= tolerance
               for finding_line in finding_lines
               for gt_line in gt_lines)


def finding_matches(finding_category, finding_lines, gt_entries, contract_source):
    for gt_index, gt in enumerate(gt_entries):
        if gt['category'] != finding_category:
            continue
        gt_lines = {int(x) for x in gt['lines']}
        if gt_lines.intersection(finding_lines) or lines_match(finding_lines, gt_lines):
            return gt_index
    return None


def evaluate_findings(findings, gt_entries, source):
    matched_gt = set()
    matched_findings = set()
    candidates = []
    for finding_index, finding in enumerate(findings):
        for gt_index, gt in enumerate(gt_entries):
            if finding['category'] != gt['category']:
                continue
            overlap = set(finding['lines']).intersection(set(gt['lines']))
            if lines_match(finding['lines'], gt['lines']):
                candidates.append((1 if overlap else 0, finding_index, gt_index))
    candidates.sort(reverse=True)
    for _, finding_index, gt_index in candidates:
        if finding_index not in matched_findings and gt_index not in matched_gt:
            matched_findings.add(finding_index)
            matched_gt.add(gt_index)
    tp = len(matched_findings)
    fp = len(findings) - tp
    fn = len(gt_entries) - len(matched_gt)
    return tp, fp, fn


def run_slither(index):
    records = []
    total_alerts = 0
    for item in index:
        source_path = GT_DIR / item['path']
        if not source_path.exists():
            records.append({'name': item['name'], 'status': 'no_source', 'findings': [], 'alerts': 0})
            continue
        source = source_path.read_text(encoding='utf-8')
        version = detect_compiler(source)
        compiler = nearest_compiler(version)
        if not compiler:
            records.append({'name': item['name'], 'status': 'compiler_unavailable', 'compiler': version, 'findings': [], 'alerts': 0})
            continue
        json_path = OUT_DIR / f"slither_{item['name']}.json"
        try:
            proc = subprocess.run(['slither', str(source_path), '--solc', str(compiler), '--json', str(json_path)], capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            records.append({'name': item['name'], 'status': 'timeout', 'compiler': version, 'findings': [], 'alerts': 0})
            continue
        findings = []
        if json_path.exists():
            try:
                data = json.loads(json_path.read_text())
                detectors = data.get('results', {}).get('detectors', [])
                for detector in detectors:
                    category = slither_check_category(detector.get('check'))
                    if not category:
                        continue
                    lines = set()
                    for element in detector.get('elements', []) or []:
                        sm = element.get('source_mapping')
                        if isinstance(sm, dict):
                            lines.update(source_lines(source, sm))
                    findings.append({'category': category, 'lines': sorted(lines), 'check': detector.get('check')})
            except Exception:
                pass
        total_alerts += len(findings)
        records.append({'name': item['name'], 'status': 'completed', 'compiler': version, 'findings': findings, 'alerts': len(findings), 'return_code': proc.returncode})
    return records, total_alerts


def mythril_issue_lines(issue, source):
    lines = set()

    line = issue.get('lineno') or issue.get('line')
    if isinstance(line, int):
        lines.add(line)

    source_location = issue.get('sourceLocation')
    if isinstance(source_location, dict):
        lines.update(source_lines(source, source_location))

    source_map = issue.get('sourceMap')
    if isinstance(source_map, str):
        match = re.match(r'^([0-9]+):([0-9]+)', source_map)
        if match:
            start = int(match.group(1))
            length = int(match.group(2))
            end = min(len(source), start + length)
            line_start = source.count('\n', 0, start) + 1
            line_end = source.count('\n', 0, end) + 1
            lines.update(range(line_start, line_end + 1))

    return sorted(lines)


def run_mythril(index):
    myth = shutil.which('myth') or str(Path.home() / '.local' / 'bin' / 'myth')
    if not Path(myth).is_file():
        myth = None
    if not myth:
        return [{'name': item['name'], 'status': 'not_installed', 'findings': [], 'alerts': 0} for item in index], 0
    records = []
    total_alerts = 0
    for item_number, item in enumerate(index, start=1):
        print(f"[Mythril] {item_number}/{len(index)} {item['name']}", flush=True)
        source_path = GT_DIR / item['path']
        if not source_path.exists():
            records.append({'name': item['name'], 'status': 'no_source', 'findings': [], 'alerts': 0, 'executable': myth})
            continue
        source = source_path.read_text(encoding='utf-8')
        version = detect_compiler(source)
        if not version:
            records.append({'name': item['name'], 'status': 'compiler_unknown', 'findings': [], 'alerts': 0, 'executable': myth})
            continue
        compiler = nearest_compiler(version)
        if not compiler:
            records.append({'name': item['name'], 'status': 'compiler_unavailable', 'compiler': version, 'findings': [], 'alerts': 0, 'executable': myth})
            continue
        mythril_version = compiler.name.replace('solc-v', '')
        json_path = OUT_DIR / f"mythril_{item['name']}.json"
        cmd = [myth, 'analyze', str(source_path), '--solv', mythril_version, '-o', 'json', '--execution-timeout', '300', '--max-depth', '32', '-t', '1', '--disable-dependency-pruning', '--no-onchain-data']
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=360)
        except subprocess.TimeoutExpired:
            records.append({'name': item['name'], 'status': 'timeout', 'compiler': version, 'findings': [], 'alerts': 0, 'executable': myth})
            continue
        findings = []
        try:
            data = json.loads(proc.stdout)
            for issue in data.get('issues', []) or []:
                category = mythril_issue_category(issue)
                if not category:
                    continue
                lines = mythril_issue_lines(issue, source)
                findings.append({'category': category, 'lines': sorted(lines), 'title': issue.get('title')})
        except Exception:
            pass
        total_alerts += len(findings)
        records.append({'name': item['name'], 'status': 'completed', 'compiler': version, 'findings': findings, 'alerts': len(findings), 'return_code': proc.returncode, 'executable': myth})
    return records, total_alerts


def evaluate_records(records, index):
    tp = fp = fn = 0
    categories = {}
    for record in records:
        item = next(item for item in index if item['name'] == record['name'])
        if record['status'] not in {'completed'}:
            fn += len(item['vulnerabilities'])
            record.update({'tp': 0, 'fp': 0, 'fn': len(item['vulnerabilities'])})
            for gt in item['vulnerabilities']:
                counts = categories.setdefault(gt['category'], {'tp': 0, 'fp': 0, 'fn': 0})
                counts['fn'] += 1
            continue
        source_path = GT_DIR / item['path']
        source = source_path.read_text(encoding='utf-8') if source_path.exists() else ''
        ctp, cfp, cfn = evaluate_findings(record['findings'], item['vulnerabilities'], source)
        tp += ctp
        fp += cfp
        fn += cfn
        record.update({'tp': ctp, 'fp': cfp, 'fn': cfn})

        matched_findings = set()
        matched_gt = set()
        matched_pairs = []
        candidates = []
        for finding_index, finding in enumerate(record['findings']):
            for gt_index, gt in enumerate(item['vulnerabilities']):
                if finding['category'] != gt['category']:
                    continue
                overlap = set(finding['lines']).intersection({int(x) for x in gt['lines']})
                if lines_match(finding['lines'], gt['lines']):
                    candidates.append((bool(overlap), finding_index, gt_index))
        for _, finding_index, gt_index in sorted(candidates, reverse=True):
            if finding_index not in matched_findings and gt_index not in matched_gt:
                matched_findings.add(finding_index)
                matched_gt.add(gt_index)
                matched_pairs.append((finding_index, gt_index))
        for category in {entry['category'] for entry in item['vulnerabilities']} | {finding['category'] for finding in record['findings']}:
            counts = categories.setdefault(category, {'tp': 0, 'fp': 0, 'fn': 0})
            gt_ids = {i for i, entry in enumerate(item['vulnerabilities']) if entry['category'] == category}
            finding_ids = {i for i, finding in enumerate(record['findings']) if finding['category'] == category}
            category_matches = [(fi, gi) for fi, gi in matched_pairs if fi in finding_ids and gi in gt_ids]
            category_tp = len(category_matches)
            counts['tp'] += category_tp
            counts['fp'] += len(finding_ids) - category_tp
            counts['fn'] += len(gt_ids) - category_tp
    return tp, fp, fn, {category: metrics(c['tp'], c['fp'], c['fn']) for category, c in sorted(categories.items())}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--split', choices=('development', 'heldout', 'all'), default='development')
    parser.add_argument('--final-evaluation', action='store_true')
    parser.add_argument('--mythril-only', action='store_true')
    parser.add_argument('--slither-only', action='store_true')
    args = parser.parse_args()
    index = load_split_index(args.split, final_evaluation=args.final_evaluation)
    suffix = args.split
    output_path = OUT_DIR / f'comparison_metrics_{suffix}.json'
    mythril_output_path = OUT_DIR / f'mythril_comparison_metrics_{suffix}.json'
    if args.mythril_only:
        mythril_records, mythril_alerts = run_mythril(index)
        mythril_tp, mythril_fp, mythril_fn, mythril_categories = evaluate_records(mythril_records, index)
        summary = {
            'dataset': f'SmartBugs Curated {args.split} split',
            'tool': 'Mythril v0.24.8',
            'matching': 'category + source-line overlap ±1 line, one-to-one matching',
            'evaluation_split': args.split,
            'contracts': len(index),
            'tool_settings': {
                'executable': next((record.get('executable') for record in mythril_records if record.get('executable')), None),
                'execution_timeout_seconds': 300,
                'process_timeout_seconds': 360,
                'max_depth': 32,
                'transaction_count': 1,
                'dependency_pruning': False,
                'onchain_data': False,
            },
            'per_category': mythril_categories,
            'bootstrap_seed': 20261220,
            'bootstrap_iterations': 1000,
            'bootstrap_confidence_intervals': bootstrap_contract_metrics(mythril_records),
            **metrics(mythril_tp, mythril_fp, mythril_fn),
            'alerts': mythril_alerts,
            'raw_records': mythril_records,
        }
        mythril_output_path.write_text(json.dumps(summary, indent=2) + '\n')
        print(json.dumps({k:v for k,v in summary.items() if k != 'raw_records'}, indent=2))
        return

    if args.slither_only:
        slither_records, slither_alerts = run_slither(index)
        slither_tp, slither_fp, slither_fn, slither_categories = evaluate_records(slither_records, index)
        summary = {
            'dataset': f'SmartBugs Curated {args.split} split',
            'tool': 'Slither',
            'evaluation_split': args.split,
            'contracts': len(index),
            'matching': 'category + source-line overlap ±1 line, one-to-one matching',
            'tool_settings': {
                'process_timeout_seconds': 300,
                'compiler_selection': 'nearest locally installed py-solc-x compiler version',
            },
            'per_category': slither_categories,
            'bootstrap_seed': 20261220,
            'bootstrap_iterations': 1000,
            'bootstrap_confidence_intervals': bootstrap_contract_metrics(slither_records),
            **metrics(slither_tp, slither_fp, slither_fn),
            'alerts': slither_alerts,
            'raw_records': slither_records,
        }
        output_path.with_name(f'slither_metrics_{suffix}.json').write_text(json.dumps(summary, indent=2))
        print(json.dumps({k:v for k,v in summary.items() if k != 'raw_records'}, indent=2))
        return

    slither_records, slither_alerts = run_slither(index)
    mythril_records, mythril_alerts = run_mythril(index)

    slither_tp, slither_fp, slither_fn, slither_categories = evaluate_records(slither_records, index)
    mythril_tp, mythril_fp, mythril_fn, mythril_categories = evaluate_records(mythril_records, index)

    framework_result = json.loads((GT_DIR / f'framework_{args.split}_evaluation.json').read_text())
    framework_contracts = [
        {'name': record['name'], 'tp': record['tp'], 'fp': record['fp'], 'fn': record['fn']}
        for record in framework_result.get('records', [])
    ]
    framework_metrics = {'tp': framework_result['tp'], 'fp': framework_result['fp'], 'fn': framework_result['fn'], 'precision': framework_result['precision'], 'recall': framework_result['recall'], 'f1': framework_result['f1']}

    summary = {
        'dataset': f'SmartBugs Curated {args.split} split',
        'evaluation_split': args.split,
        'contracts': len(index),
        'matching': 'category + source-line overlap ±1 line, one-to-one matching',
        'tool_settings': {
            'slither_process_timeout_seconds': 300,
            'slither_compiler_selection': 'nearest locally installed py-solc-x compiler version',
            'mythril_execution_timeout_seconds': 300,
            'mythril_process_timeout_seconds': 360,
            'mythril_max_depth': 32,
            'mythril_transaction_count': 1,
            'mythril_dependency_pruning': False,
            'mythril_onchain_data': False,
        },
        'framework': {**framework_metrics, 'per_category': framework_result['per_category'], 'alerts': framework_result['tp'] + framework_result['fp'], 'contract_records': framework_result['records']},
        'slither': {**metrics(slither_tp, slither_fp, slither_fn), 'per_category': slither_categories, 'bootstrap_confidence_intervals': bootstrap_contract_metrics(slither_records), 'alerts': slither_alerts, 'raw_records': slither_records},
        'mythril': {**metrics(mythril_tp, mythril_fp, mythril_fn), 'per_category': mythril_categories, 'bootstrap_confidence_intervals': bootstrap_contract_metrics(mythril_records), 'alerts': mythril_alerts, 'raw_records': mythril_records},
        'framework_vs_slither_paired_test': paired_framework_slither_test(framework_contracts, slither_records),
    }
    output_path.write_text(json.dumps(summary, indent=2))
    print(json.dumps({k:v for k,v in summary.items() if k != 'slither' and k != 'mythril'}, indent=2))
    print(json.dumps({'slither': {k:v for k,v in summary['slither'].items() if k != 'raw_records'}, 'mythril': {k:v for k,v in summary['mythril'].items() if k != 'raw_records'}}, indent=2))


if __name__ == '__main__':
    main()
