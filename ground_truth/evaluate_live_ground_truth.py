import json
from pathlib import Path

ROOT = Path('/Users/ashishraha/AI Detector')
GT_DIR = ROOT / 'ground_truth'
TEMPLATE = GT_DIR / 'live_contract_ground_truth_template.json'
OUTPUT = GT_DIR / 'live_contract_ground_truth_evaluation.json'


def ratio(numerator, denominator):
    return numerator / denominator if denominator else 0.0


def evaluate():
    records = json.loads(TEMPLATE.read_text(encoding='utf-8'))
    tp = fp = fn = 0
    unlabeled = []

    for record in records:
        confirmed = record.get('confirmed_vulnerabilities') or []
        false_positives = record.get('confirmed_false_positives') or []
        unverifiable = record.get('unverifiable_findings') or []
        status = record.get('manual_audit_status', 'pending')

        if status != 'confirmed':
            unlabeled.append(record.get('contract'))

        tp += len(confirmed)
        fp += len(false_positives)
        fn += len(unverifiable)

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    summary = {
        'dataset': 'Live deployed-contract independent ground truth',
        'contracts': len(records),
        'unlabeled_contracts': unlabeled,
        'tp': tp,
        'fp': fp,
        'fn': fn,
        'precision': round(precision, 4),
        'recall': round(recall, 4),
        'f1': round(f1, 4),
        'meaning': 'These metrics are computed only after independent evidence is populated and manually reviewed.',
    }
    OUTPUT.write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    evaluate()
