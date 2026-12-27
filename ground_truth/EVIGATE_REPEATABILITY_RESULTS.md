# EviGate Development Repeatability — Nine Clean LLM Invocations

## Protocol

- Corpus: locked SmartBugs development split, 73 contracts and 97 annotations.
- Base invocations: 3 clean, comment-stripped invocations in `llm_only_development_clean.json`.
- Additional invocations: 6 clean, comment-stripped invocations in `llm_only_development_repeat6.json`.
- Total invocations: 9.
- Three-invocation groups: all combinations of 9 invocations taken three at a time: $C(9,3)=84$.
- Finding identity: normalized category, function name, and 1-based line range.
- LLM F1: scored against the public development annotations with category plus source-line overlap within 1 line and one-to-one matching.
- EviGate consensus: for each EviGate finding, retain it when at least 2 of 3 independent invocations match it under category-plus-line agreement. One-to-one matching is applied per invocation. If an invocation contract record fails, it fails open for that contract.
- Exact agreement: fraction of the 73 contracts for which all invocations in the group produced exactly identical finding sets.
- Per-contract Jaccard: for a contract, $J(A,B)=|A\cap B|/|A\cup B|$; each run finding is represented by category, function, and line range.
- Triple Jaccard: $|A\cap B\cap C|/|A\cup B\cup C|$ for a three-run group.

## Individual invocation F1

| Invocation | Precision | Recall | F1 |
|---:|---:|---:|---:|
| 1 | 0.5508 | 0.6701 | 0.6047 |
| 2 | 0.5766 | 0.6598 | 0.6154 |
| 3 | 0.5750 | 0.7113 | 0.6359 |
| 4 | 0.5741 | 0.6598 | 0.6226 |
| 5 | 0.5701 | 0.7113 | 0.6330 |
| 6 | 0.5761 | 0.7010 | 0.6326 |
| 7 | 0.5798 | 0.7113 | 0.6389 |
| 8 | 0.5864 | 0.7010 | 0.6385 |
| 9 | 0.5948 | 0.7113 | 0.6479 |

Across 9 invocations:

- Mean F1: **0.629944**
- Population SD: **0.012607**
- Range: **0.6047–0.6479**

## Repeated set agreement

Across all 9 invocations:

- Contracts with exactly identical finding sets across all 9 invocations: **19 / 73 = 26.03%**.
- Mean pairwise per-contract Jaccard: **0.603133** across all invocation pairs and contracts.
- Mean per-contract pairwise Jaccard SD across contracts: **0.282967**.
- Median per-contract pairwise Jaccard: **0.5000**.
- Minimum/maximum per-contract pairwise Jaccard: **0.055556 / 1.0000**.

## All 84 possible three-invocation groups

| Metric | Mean | Population SD |
|---|---:|---:|
| Exact-contract agreement | 39.4977% | 3.7386 percentage points |
| Pairwise Jaccard | 0.603133 | 0.027119 |
| Triple Jaccard | 0.470819 | 0.034693 |
| EviGate consensus F1 | 0.607662 | 0.007118 |
| Consensus alerts | 53.654762 | 1.277032 |

Group F1 range: **0.5906–0.6316**.

The original first three invocations:

- F1: 0.6047, 0.6154, 0.6359
- Exact-contract agreement: **29 / 73 = 39.7260%**
- Pairwise Jaccard: **0.584790**
- Triple Jaccard: **0.467694**
- EviGate consensus F1: **0.6093**
- EviGate consensus alerts: **54**

## Exact saved-output 84-group rescore

Parity: invocations **(1, 2, 3)** produce **TP 47, FP 19, FN 50, 66 alerts, precision 0.7121, F1 0.5767**. This matches the exact runtime implementation in `agreement.py`.

| Metric | Mean | SD | Min | Max |
|---|---:|---:|---:|---:|
| F1 | 0.571383 | 0.009431 | 0.547600 | 0.586800 |
| Precision | 0.674800 | 0.024029 | 0.636400 | 0.730200 |
| Alerts | 71.369048 | 2.898192 | 63 | 77 |

## Finding-level exact agreement

Finding identity includes contract path, normalized category, function name, line_start and line_end.

| Invocation set | Findings in all 3 | Findings in any 3 | Exact agreement |
|---|---:|---:|---:|
| Runs 1–3 | 55 | 195 | 28.2051% |
| Runs 4–6 | 56 | 193 | 29.0155% |
| Runs 7–9 | 54 | 190 | 28.4211% |
| All 9 invocations | 31 | 291 | 10.6529% |

This is the finding-level analogue of the earlier held-out 59.0% result. Contract-level agreement is not used here.

### Non-overlapping invocation groups

| Group | LLM invocation F1 values | EviGate consensus | Alerts | Precision | Recall |
|---|---|---|---:|---:|---:|
| Runs 1–3 | 0.6047, 0.6154, 0.6359 | 47 TP / 19 FP / 50 FN | 66 | 0.7121 | 0.4845 |
| Runs 4–6 | 0.6226, 0.6330, 0.6326 | 47 TP / 24 FP / 50 FN | 71 | 0.6620 | 0.4845 |
| Runs 7–9 | 0.6389, 0.6385, 0.6479 | 49 TP / 25 FP / 48 FN | 74 | 0.6622 | 0.5052 |

Across all 84 consensus groups:

- 137 deterministic candidate instances.
- 58 always kept.
- 54 always dropped.
- 25 sometimes kept and sometimes dropped.

## Interpretation

- Individual clean invocations are fairly close in F1 (SD 0.012607), but finding-level sets vary substantially across invocations.
- Finding-level agreement is 28.2051%, 29.0155%, and 28.4211% for the three non-overlapping 3-run sets; all 9 invocations agree at 31/291=10.6529%.
- The exact 84-group EviGate consensus F1 mean is 0.571383 with SD 0.009431 and range 0.547600–0.586800.
- The exact 84-group precision mean is 0.674800 with SD 0.024029 and range 0.636400–0.730200.
- The exact 84-group alert mean is 71.369048 with SD 2.898192 and range 63–77.
- EviGate is stable in alert count, but repeatability is not complete: 58 of 137 deterministic candidates are always kept, 54 always dropped, and 25 sometimes kept and sometimes dropped across the 84 groups.

## Reproducible artifacts

- Exact repeatability artifact: `ground_truth/evigate_repeatability_exact.json`
- Earlier contract-level repeatability artifact: `ground_truth/evigate_repeatability_development.json`
- Exact measurement script: `ground_truth/evaluate_repeatability_from_saved_outputs.py`
