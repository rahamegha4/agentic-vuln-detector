# Second Pre-declared Held-out Results

## Disclosure and scoring correction

This is the second pre-declared held-out analysis requested on 2026-12-23, separate from the original held-out protocol attempt in `heldout_final_evaluation_started.json`. The original marker is unchanged. The three LLM-only outputs were generated once per contract/run (48 contracts × 3); this correction re-scores those saved outputs using the frozen 2-of-3 agreement rule. **No new held-out inference, prompt tuning, or threshold tuning was performed during this correction.**

The first report incorrectly treated per-run one-pass corroboration as the hybrid and attributed its metrics to the frozen agreement system. Those per-run figures are superseded. The corrected hybrid is one consensus result: for each EviGate finding, require matching category and source lines (overlap or ≤1-line gap) from at least 2 of the 3 independent LLM-only runs. Matching is one-to-one within each run. If any of the three contract-level calls fails, the system fails open for that contract and retains all EviGate findings. The LLM never receives EviGate candidate findings and cannot add or rewrite report findings. See `hybrid_frozen_config.json`.

## Protocol

- Locked SmartBugs held-out split: 48 contracts; annotation matching uses normalized category, source-line distance ≤1, and one-to-one assignment.
- Clean LLM-only: three runs, `gpt-6.1-sol`, temperature 1; Solidity comments removed; source-only prompt without filenames or paths; 60-second timeout and up to two retries.
- The API model inventory returned model ID `gpt-6.1-sol`, owner `system`, created timestamp 2026-09-27T23:47:54Z. The API inventory exposes no dated snapshot/version suffix.
- Confidence intervals resample contracts. Hybrid-minus-LLM paired intervals use the same sampled contracts; the LLM metric is averaged across its three existing runs for each sample. 10,000 resamples.

## Aggregate results

| System | Alerts | TP | FP | FN | Precision | Recall | F1 | 95% contract-bootstrap CI for F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| EviGate / framework | 85 | 37 | 48 | 24 | 0.4353 | 0.6066 | 0.5068 | 0.4113–0.6000 |
| Frozen 2-of-3 agreement hybrid | 46 | 36 | 10 | 25 | 0.7826 | 0.5902 | 0.6729 | 0.5625–0.7925 |
| Clean LLM-only (mean of 3 runs) | 72, 72, 74 | 47/run | 25, 25, 27 | 14/run | 0.6469* | 0.7705* | 0.7033* | 0.6334–0.7784* |
| Slither (cached offline score) | 170 | 46 | 124 | 15 | 0.2706 | 0.7541 | 0.3983 | 0.2492–0.6241 |
| Mythril | — | — | — | — | — | — | Not available | Not available |

`*` Mean across the three run-level metrics; for LLM-only, counts are given by run above rather than incorrectly pooling stochastic outputs. Slither is an offline score of cached per-contract output, not a completed coordinator run.

### Run-specific LLM-only results

| Run | Alerts | TP | FP | FN | Precision | Recall | F1 | Successful calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 72 | 47 | 25 | 14 | 0.6528 | 0.7705 | 0.7068 | 47/48 |
| 2 | 72 | 47 | 25 | 14 | 0.6528 | 0.7705 | 0.7068 | 47/48 |
| 3 | 74 | 47 | 27 | 14 | 0.6351 | 0.7705 | 0.6963 | 47/48 |

All three failed calls ended with JSON-decode errors after the configured retry policy. For each run, the failure was one contract-level response; the hybrid therefore failed open for that contract.

### Per-category performance

LLM-only counts and metrics are mean run-level values; the hybrid values are the exact single consensus output.

| Category | Hybrid TP / FP / FN | Hybrid P / R / F1 | LLM-only mean TP / FP / FN | LLM-only mean P / R / F1 |
|---|---:|---:|---:|---:|
| Access control | 4 / 1 / 4 | 0.8000 / 0.5000 / 0.6154 | 7.00 / 11.67 / 1.00 | 0.3752 / 0.8750 / 0.5252 |
| Arithmetic | 2 / 6 / 4 | 0.2500 / 0.3333 / 0.2857 | 5.00 / 7.33 / 1.00 | 0.4060 / 0.8333 / 0.5458 |
| Reentrancy | 11 / 1 / 1 | 0.9167 / 0.9167 / 0.9167 | 12.00 / 1.00 / 0.00 | 0.9231 / 1.0000 / 0.9600 |
| Time manipulation | 1 / 1 / 3 | 0.5000 / 0.2500 / 0.3333 | 1.00 / 1.00 / 3.00 | 0.5000 / 0.2500 / 0.3333 |
| Unchecked low-level calls | 18 / 1 / 13 | 0.9474 / 0.5806 / 0.7200 | 22.00 / 4.67 / 9.00 | 0.8253 / 0.7097 / 0.7630 |

### Paired hybrid-minus-LLM-only differences

| Metric | Mean difference | 95% paired contract-bootstrap CI |
|---|---:|---:|
| F1 | −0.0304 | −0.1268 to +0.0688 |
| Precision | +0.1357 | −0.0677 to +0.3426 |

The intervals include zero for both differences. The hybrid improved precision point-estimate relative to LLM-only while reducing recall; the data do not establish a statistically clear F1 or precision difference under this bootstrap.

### Corrected paired baseline comparisons

| Comparison | Metric | Hybrid minus baseline | 95% paired contract-bootstrap CI |
|---|---|---:|---:|
| Hybrid − EviGate | F1 | +0.1661 | +0.0956 to +0.2443 |
| Hybrid − EviGate | Precision | +0.3473 | +0.1834 to +0.5452 |
| Hybrid − Slither (cached) | F1 | +0.2746 | +0.0783 to +0.3860 |
| Hybrid − Slither (cached) | Precision | +0.5120 | +0.3880 to +0.5756 |

These intervals supersede the earlier per-run hybrid intervals. They are paired, 10,000-resample bootstrap intervals from the 48-contract held-out set. Both F1 and precision differences are positive and exclude zero for both baseline comparisons in this correction.

## Model usage, runtime, and estimated cost

| Run | Input tokens | Output tokens | Total tokens | Tokens / contract | Mean runtime / contract | Recorded-usage cost estimate |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 30,929 | 27,010 | 57,939 | 1,207.06 | 17.679 s | $0.331958 |
| 2 | 30,929 | 26,620 | 57,549 | 1,198.94 | 14.286 s | $0.328058 |
| 3 | 30,929 | 27,373 | 58,302 | 1,214.62 | 15.478 s | $0.335588 |
| **Total / mean** | **92,787** | **81,003** | **173,790** | **1,206.88** | **15.814 s** | **$0.995604 total; $0.006914 per contract-run** |

Estimate uses Standard rates published for `gpt-6.1-sol`: $2.00 per 1M input tokens and $10.00 per 1M output tokens, as listed on the [OpenAI API pricing page](https://developers.openai.com/api/docs/pricing/) (accessed 2026-12-23). This is an estimate based on usage returned and saved by the API; the evaluator overwrites usage on retries, so malformed intermediate responses may make the total a slight undercount. Actual billing may also reflect cached tokens or account-specific terms.

LLM call coverage was 141/144 (97.9%); there were three final JSON-decode failures. Mean exact finding agreement between pairs of LLM runs was 59.03%. The corrected hybrid is a single 3-run consensus, so repeated-group stability was not measured; the earlier 97.22% figure was for the superseded per-run filter and must not be used.

## Mythril decision

Mythril remains **unavailable**. The first held-out attempt stopped during contract 16 of 48 and wrote no complete summary. The original held-out one-shot marker prohibits rerunning that same split. We do not report the partial run as a baseline; Mythril would require a new, independently locked holdout or benchmark.

## Limitations

These are static matches to public annotations; they do not prove exploitability or completeness. The hybrid scores in this report are computed from the existing held-out LLM-only responses and the previously recorded EviGate findings under the frozen rule. They are not results of the older candidate-facing `llm_filter` mechanism, and no new held-out API request was made while correcting the scoring/runtime mismatch.
