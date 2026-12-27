# Final Evaluation Status

## Protocol state

- SmartBugs split was locked before the final run: 121 contracts, 73 development, 48 held out.
- Held-out evaluation was started once on 2026-12-20. The permanent marker is `heldout_final_evaluation_started.json`; reruns are prohibited.
- Framework/EviGate held-out evaluation completed and is recorded in `framework_heldout_evaluation.json`.
- The combined Slither/Mythril process was interrupted while Mythril was analyzing held-out contract 16 of 48. The one-shot marker remains `incomplete`; do not rerun or tune on held-out data.
- All 48 cached Slither JSON results were available and scored offline in `slither_cached_heldout_evaluation.json`. This score is explicitly postprocessed from caches; it was not produced by a completed coordinator run.
- No complete Mythril held-out summary exists. The LLM-only baseline was skipped because no API key was configured.

## Framework / EviGate on held-out (n=48 contracts)

| Category | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Access control | 4 | 8 | 4 | 0.3333 | 0.5000 | 0.4000 |
| Arithmetic | 2 | 18 | 4 | 0.1000 | 0.3333 | 0.1538 |
| Reentrancy | 11 | 6 | 1 | 0.6471 | 0.9167 | 0.7586 |
| Time manipulation | 1 | 1 | 3 | 0.5000 | 0.2500 | 0.3333 |
| Unchecked low-level calls | 19 | 15 | 12 | 0.5588 | 0.6129 | 0.5846 |
| **Overall** | **37** | **48** | **24** | **0.4353** | **0.6066** | **0.5068** |

Contract-bootstrap 95% CI for framework F1: 0.4113–0.6000 (1,000 resamples; seed 20261201).

## Slither on held-out (offline score of cached JSON, n=48)

| Category | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Access control | 5 | 13 | 3 | 0.2778 | 0.6250 | 0.3846 |
| Arithmetic | 0 | 0 | 6 | 0.0000 | 0.0000 | 0.0000 |
| Reentrancy | 12 | 62 | 0 | 0.1622 | 1.0000 | 0.2791 |
| Time manipulation | 3 | 28 | 1 | 0.0968 | 0.7500 | 0.1714 |
| Unchecked low-level calls | 26 | 21 | 5 | 0.5532 | 0.8387 | 0.6667 |
| **Overall** | **46** | **124** | **15** | **0.2706** | **0.7541** | **0.3983** |

Contract-bootstrap 95% CI for Slither F1: 0.2492–0.6241 (1,000 resamples; seed 20261220). Paired bootstrap framework-minus-Slither F1 difference: 0.1085, 95% CI [-0.0978, 0.2593] (2,000 resamples). McNemar contract-level exact two-sided p=0.266846. These are exploratory because cached scores were obtained by offline recovery after the interrupted tool workflow.

## Still outstanding

- Mythril held-out metric and its paired comparison with framework/Slither.
- LLM-only baseline (three runs) and held-out comparison; API credentials absent at execution time.
- Human adjudication of all development FP/FN causes; current error analysis remains heuristic triage.
- Two-rater explanation scoring; 40 fallback-only cases were prepared, but no rater annotations exist and no LLM explanations were generated.
- Three new live-benchmark runs and manual comparison with audit reports. The previous repeat outputs only support count/status consistency, not finding-level confirmation. No RPC/explorer credentials or local node were available during this session.
- The development target of at least 50% precision with at least 60% recall was not met (final development framework: precision 44.53%, recall 62.89%). Validation threshold sweep did not achieve 20% FP reduction within a three-TP loss budget.

## Remaining-step runbook

1. Configure credentials locally in the shell or a private environment file; never paste API keys into chat or commit them. For the OpenAI-compatible provider, set `OPENAI_API_KEY` and verify `OPENAI_MODEL`, `OPENAI_BASE_URL`, and `LLM_TIMEOUT` locally. For live analysis, set `BLOCKCHAIN_RPC_URL` and `ETHERSCAN_API_KEY`.
2. Before spending on the full development LLM baseline, run the development-only smoke test `PYTHONPATH=src:ground_truth .venv/bin/python ground_truth/evaluate_llm_only.py --split development --runs 1 --limit 2 --output ground_truth/llm_only_smoke.json`. Then run the requested three repeats on all 73 development contracts with `--runs 3 --resume` and a separate output such as `ground_truth/llm_only_development.json`.
3. Generate LLM explanations and a blinded paired packet with `PYTHONPATH=src:ground_truth .venv/bin/python ground_truth/prepare_explanation_review.py --sample-size 40 --blind --output ground_truth/development_explanation_review_blinded.json`. Share only that blinded packet with both raters; keep the `_answer_key.json` private. After both raters complete `rater_1` and `rater_2` A/B ratings, run `score_explanation_review.py` with the packet and private `--answer-key`.
4. No per-contract Mythril checkpoint was produced by the interrupted held-out run. Under the current protocol, leave Mythril held-out metrics unavailable: do not rerun Mythril or remove/change the one-shot marker. A new locked holdout or independent second benchmark would be needed to evaluate Mythril afresh.
5. Before starting new live runs, use `PYTHONPATH=src .venv/bin/python run_repeated_benchmark.py --preflight`; it checks configuration without making network calls. Once configured, launch `run_repeated_benchmark.py` normally. Framework results checkpoint by contract/iteration. Add a separate reviewer-confirmation file from public audit evidence; repeatability alone is not audit confirmation.

## Work prepared in the current continuation

- The explanation-review script now supports randomized A/B labels and keeps the key in a separate file. A 40-case fallback-only packet is ready at `development_explanation_review_blinded.json`; the paired private key is `development_explanation_review_blinded_answer_key.json`. Neither human ratings nor any LLM explanations are present yet. Do not send the answer key to raters.
- The LLM-only and explanation-generation scripts have atomic partial-result writes and LLM-only run resume support. They were not launched because `OPENAI_API_KEY` remains unset.
- The live benchmark now has a credential preflight and framework checkpoints. Preflight found `BLOCKCHAIN_RPC_URL` and `ETHERSCAN_API_KEY` unset; no network calls were made.
- Mythril resume was deliberately not enabled after inspection found no per-contract held-out Mythril checkpoint. The permanent holdout marker remains `incomplete` with `reruns_allowed=false`.
