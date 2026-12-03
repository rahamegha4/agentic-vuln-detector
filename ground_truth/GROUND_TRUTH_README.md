# Ground-Truth Methodology

## 1. Public labeled corpus

The `smartbugs_subset/` files and `smartbugs_subset_index.json` contain independent DASP/SWC-style vulnerability annotations copied from SmartBugs Curated. This dataset is used to calculate precision, recall, false positives, false negatives, and per-category performance for the framework and comparison tools.

## 2. Live deployed-contract validation

The `live_contract_ground_truth_template.json` file is not a security claim. It must be populated using independent evidence such as:

- formal audit reports,
- disclosed protocol incidents,
- known exploit transaction records,
- verified test-fork exploit reproduction,
- or a manual source review by at least two independent reviewers.

## 3. Labeling rule

A finding is a true positive only if all applicable evidence is documented:

- contract and address,
- exact function and source line,
- vulnerability category,
- attacker-controlled input or state,
- reachable execution path,
- and meaningful financial or protocol impact.

A static pattern without a feasible exploit path is not automatically a true positive. It is a false positive, low-impact warning, or unverifiable finding based on the protocol and available evidence.

## 4. Tool scope

Do not use Slither or Mythril output to label ground truth. They are candidate detector outputs and must be compared against independent labels.

## 5. Evaluator v2 methodology

The evaluator now applies all of the following rules:

- A finding is deduplicated within a contract by type, function, and source range.
- Category mapping is exact.
- Matching requires category agreement and either function agreement or source-line overlap.
- Matches are one-to-one: a finding or public label cannot be counted as a match more than once.
- The highest-scoring candidate is selected deterministically.
- Missing source files are reported and excluded rather than silently ignored.
- The public index is fingerprinted with SHA-256.
- Contract-resampled bootstrap confidence intervals are generated reproducibly.

The JSON output contains aggregate and per-category metrics, bootstrap intervals, enriched ground-truth functions, individual matches, unmatched findings, evaluator version, corpus hash, and evaluation timestamp.

## 6. Recommended label extensions

When manually reviewing a public or live label, record:

- `function`
- `line_start` and `line_end`
- `status`: `confirmed`, `candidate`, or `benign`
- SWC or DASP identifier
- attacker-controlled input or state
- reachable execution path
- financial or protocol impact
- reviewer identity and review status
- evidence URL

A static pattern alone is not sufficient for an exploitability claim.

## 7. Ablation study

Run `PYTHONPATH=src python ground_truth/evaluate_ablation.py` to compare:

1. deterministic detection without agent validation;
2. detection with agent-based validation; and
3. detection with agent validation and LLM-assisted reasoning.

The first stage runs deterministic contract detectors. The second applies deduplication and confidence/evidence validation. The third retains the validated detector findings and invokes the configured LLM reasoner for explanations and exploit-path text.

Reasoning is intentionally not used to relabel findings in this ablation. It therefore evaluates the explanation-stage component rather than LLM classification. Without an API key, the reasoner reports deterministic fallback usage.
