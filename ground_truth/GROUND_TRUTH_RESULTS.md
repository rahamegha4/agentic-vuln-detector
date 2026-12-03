# Ground-Truth Evaluation Results

## Public ground-truth corpus

The public ground-truth source is **SmartBugs Curated**:

- Repository: https://github.com/smartbugs/smartbugs-curated
- Vulnerability index: `vulnerabilities.json`
- Annotation format: DASP/SWC-style vulnerability categories and vulnerable source lines
- Public files included: 143 Solidity contracts
- Public vulnerability entries: 207
- Relevant evaluated subset: 121 contracts

The labels used here were copied from the public `vulnerabilities.json` index and the corresponding Solidity files. The files cover reentrancy, arithmetic, access control, unchecked low-level calls, and time manipulation.

## Framework ground-truth metrics

The framework was executed against 121 labeled contracts in the selected public subset using evaluator v2. The final matching method requires category agreement and either function agreement or source-line overlap, with one-to-one matching.

| Metric | Value | 95% bootstrap confidence interval |
|---|---:|---:|
| True positives | 51 | Not applicable |
| False positives | 156 | Not applicable |
| False negatives | 107 | Not applicable |
| Precision | 0.2464 | 0.1825–0.3371 |
| Recall | 0.3228 | 0.2400–0.4088 |
| F1 score | 0.2795 | 0.2131–0.3591 |

### Per-category results

| Category | True positives | False positives | False negatives | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Arithmetic | 17 | 74 | 6 | 0.1868 | 0.7391 | 0.2982 |
| Unchecked low-level calls | 25 | 45 | 50 | 0.3571 | 0.3333 | 0.3448 |
| Access control | 0 | 19 | 21 | 0.0000 | 0.0000 | 0.0000 |
| Time manipulation | 2 | 15 | 5 | 0.1176 | 0.2857 | 0.1667 |
| Reentrancy | 7 | 3 | 25 | 0.7000 | 0.2188 | 0.3333 |

## Interpretation

These are preliminary static matching results and should be interpreted cautiously.

- The framework has a reentrancy false-positive count of 3 in the labeled subset, but a reentrancy recall of 7/32 according to the strict category-and-line matching implementation.
- Arithmetic detection produced the highest true-positive count in this subset, but also many false positives.
- Access-control recall was 0 under the strict line-matching method.
- The evaluator does not yet prove exploitability. It matches detector category and source line against public annotations.

## Important research limitation

The 20 deployed mainnet contracts are not included in the SmartBugs Curated ground-truth corpus. Therefore:

- `live_contract_ground_truth_template.json` remains `pending`,
- no live WETH, USDC, DAI, Uniswap, 1inch, AAVE, or WBTC finding has been confirmed by these public labels,
- the framework's 43-live-contract findings cannot yet be called true positives or false positives,
- and precision/recall for the live benchmark remain future work.

## Required live-contract ground truth

For each live contract finding, obtain one or more independent sources:

1. published security audit report,
2. disclosed exploit or incident report,
3. mainnet transaction evidence,
4. verified test-fork exploit reproduction,
5. or agreement from at least two independent manual reviewers.

Every live finding must be mapped to:

- contract address,
- contract and function name,
- exact source location,
- vulnerability category,
- attacker-controlled input or state,
- reachable execution path,
- financial or protocol impact,
- and source URL or evidence artifact.

## Files generated

- `ground_truth/framework_ground_truth_evaluation.json`
- `ground_truth/smartbugs_vulnerabilities.json`
- `ground_truth/smartbugs_subset/`
- `ground_truth/smartbugs_subset_index.json`
- `ground_truth/live_contract_ground_truth_template.json`
- `ground_truth/GROUND_TRUTH_README.md`
