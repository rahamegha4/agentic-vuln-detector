# SAINT: Required Research-Method Details

## 1. Live-Contract Repetition Protocol

The framework was executed against 20 deployed contracts for three iterations. The 43 findings are the total finding count for each iteration. The count was not a cumulative count across runs.

| Run | Finding count | Contracts with findings | Unique contract-finding pairs across run | Population standard deviation of contract finding counts | Status consistency |
|---:|---:|---:|---:|---:|---:|
| 1 | 43 | 9 | 43 | 0.0 | 17 `ok`; 3 unavailable-source records |
| 2 | 43 | 9 | 43 | 0.0 | 17 `ok`; 3 unavailable-source records |
| 3 | 43 | 9 | 43 | 0.0 | 17 `ok`; 3 unavailable-source records |
| Across all runs | 129 observations | 9 contracts per run | 43 unique pairs from at least Run 1 | 0.0 per contract across the three runs | Complete finding-count and status consistency |

The standard deviation is calculated over the three finding counts for each contract:

$$
\sigma_c = \sqrt{\frac{1}{3}\sum_{i=1}^{3}(n_{ci}-\bar n_c)^2}
$$

The reported maximum is the maximum population standard deviation among all 20 contracts. It measures finding-count repeatability only. The stored benchmark contains finding counts and status values, but it does not provide a separate stable finding-ID field. Therefore, the paper must not claim complete identity and severity consistency across runs unless the raw findings are compared one-to-one for type, function, source range, and severity. It is valid to claim only finding-count and status consistency.

### Contract-level run data

The framework aggregate should be read from `repeated_benchmark/framework_repeated.json`. Contract finding counts for the three runs are stored in each aggregate entry under `iterations`.

## 2. Public Ground-Truth Protocol

### Corpus selection

The public corpus contains 143 SmartBugs Curated contracts and 207 annotated vulnerability entries. The evaluator uses 121 contracts for which the local source path is present and which belong to the selected five-category subset:

| Category | Contracts |
|---|---:|
| Access control | 18 |
| Arithmetic | 15 |
| Reentrancy | 31 |
| Time manipulation | 5 |
| Unchecked low-level calls | 52 |
| **Total** | **121** |

The selected labels were copied from the public SmartBugs `vulnerabilities.json` index and corresponding Solidity source files. No live-contract finding was used to establish public ground truth.

### Matching rule

A predicted finding matches a public label when:

1. Categories map to the same category.
2. The finding overlaps at least one annotated source line or the predicted function matches the label's function.
3. The match is one-to-one.

The greedy matching procedure ranks all valid category/location candidates and accepts only the highest-scoring unmatched pair. Therefore, neither a finding nor a label can be counted more than once.

At finding level:

- TP: matched finding-label pair.
- FP: detected finding with no unmatched public label.
- FN: public label with no unmatched detected finding.
- TN and specificity: not reported because the corpus does not define a complete vulnerability-negative finding population.

### Missing data

A source path absent from the local subset is excluded and reported in `missing_sources`. Missing public source files are not silently counted as correct negatives or false negatives. The public evaluation includes no live deployed-contract source limitation in the 121 contract list.

## 3. Five-Fold Held-Out Protocol

The five-fold result is not cross-validation of a trained model. SAINT's rules are fixed before evaluation and no learned parameters are selected using held-out folds.

A deterministic hash of each contract path assigns the contract to fold 0–4:

$$
fold = int(hash256(contract\ path)[0:4]) \bmod 5
$$

The reported fold result contains all contracts assigned to that fold. It is a contract-held-out stability estimate, not a category-stratified split. Thresholds, category mappings, prompts, and detector rules were not tuned on a held-out fold.

Near-duplicate contract variants can appear in different categories or folds because the split is path-hash based. Therefore, the five-fold protocol should not be used to claim model generalization between substantially similar SmartBugs variants.

The aggregate 121-contract result is the single deterministic evaluation of all contracts. The fold results are repeatability estimates over deterministic contract partitions.

## 4. Ablation Protocol

A. Detection only: deterministic detectors without validation.

B. Detection + validation: deterministic detectors plus finding deduplication and confidence/evidence validation.

C. Detection + validation + LLM: the validated findings also receive LLM or deterministic-fallback explanations.

The LLM stage does not add, remove, or relabel findings. It therefore is not currently a classification agent.

Run `PYTHONPATH=src python ground_truth/evaluate_ablation.py` to regenerate:

- finding counts;
- TP, FP and FN;
- precision, recall and F1;
- elapsed runtime;
- LLM reasoner calls; and
- deterministic fallback calls.

## 5. Slither and Mythril Operational Configuration

### Slither

The repeated benchmark executed Slither from the source path with:

- explicit `--solc` compiler binary;
- `--json` output;
- 300-second process timeout;
- detected compiler version from the source pragma;
- all locally available Slither detectors selected through the default Slither configuration.

Slither status meanings:

- `findings`: JSON detector findings were available.
- `ok`: analysis completed and zero detector findings were parsed.
- `no_source`: verified source was unavailable.
- `compiler_unavailable`: source existed but the exact compiler binary was unavailable locally.
- `timeout`: process exceeded 300 seconds.

No independent ground-truth label set was used to classify Slither findings. The 411 result is a raw detector-finding count, not precision or recall.

### Mythril

The repeated benchmark used `/tmp/mythril-env/bin/myth` when available or `myth` from PATH with:

- `myth analyze`;
- `--solv` compiler version;
- `-o json`;
- `--execution-timeout 45`;
- `--max-depth 5`;
- `-t 1`;
- `--disable-dependency-pruning`;
- `--no-onchain-data`;
- subprocess timeout 90 seconds in `run_repeated_benchmark.py`.

A separate repeated script used 30-second execution timeout and 60-second process timeout.

Mythril status meanings:

- `ok`: process return code 0.
- `completed_with_warning`: process returned a nonzero code but produced JSON issue data.
- `timeout`: process exceeded the subprocess timeout.
- `no_source`: source was unavailable.
- `compiler_unknown`: no recognizable Solidity pragma/compiler version was found.

No independent ground-truth label set was used to classify Mythril findings. The two reported findings are operational completed issues, not confirmed vulnerabilities.

## 6. Definition of Finding and Status

A SAINT finding is a structured detector result after validation. It includes:

- vulnerability type;
- severity;
- confidence;
- function name;
- source start and end lines;
- evidence; and
- reasoning/recommendation fields.

Status consistency means only that the live-contract validator status was identical across the three runs. It does not demonstrate identical finding identities or severities. Finding identity consistency can be claimed only after an exact comparison over type, function, source range, severity, and evidence.

## 7. Reproducibility Commands

```bash
PYTHONPATH=src python run_repeated_benchmark.py
PYTHONPATH=src python ground_truth/evaluate_framework_ground_truth.py
PYTHONPATH=src python ground_truth/evaluate_ablation.py
PYTHONPATH=src python ground_truth/evaluate_live_ground_truth.py
```
