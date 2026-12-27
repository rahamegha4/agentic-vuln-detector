# Agentic Blockchain Vulnerability Detector

A detection-first blockchain security framework focused on identifying smart contract vulnerabilities, agentic validation, and LLM-based reasoning.

## Features

- Solidity contract parsing
- Vulnerability detection for common patterns
- Multi-agent validation workflow
- Contract graph analysis
- Severity and confidence scoring
- Optional LLM-based reasoning using OpenAI-compatible APIs
- JSON report output

## Architecture

The framework is built around a multi-agent orchestrator that runs in sequence:

- planner
- parser
- graph builder
- detector
- specialized vulnerability agents
- validator
- independent three-run LLM agreement filter (two-of-three quorum)
- reasoner
- reporter

Deterministic detectors are the only source of reportable findings. The LLM independently scans source-only prompts three times; a deterministic candidate survives only if at least two successful LLM runs independently report the same normalized category within one source line. The LLM never receives EviGate candidates and cannot add or rewrite findings. If any run is unavailable or malformed, the pipeline fails open and retains the deterministic findings for that contract. The Reporting Agent emits only surviving findings. No human-review or analyst-approval state is part of the scan result.

If an API key is present, the three independent detector runs and explanation generator call the configured OpenAI-compatible endpoint. Without a key, the detector pipeline remains usable and findings are retained with deterministic fallback explanations.

## Environment configuration

Copy the sample environment file:

```bash
cp .env.example .env
```

Then fill in your values:

```bash
LLM_PROVIDER=openai
OPENAI_API_KEY=your_api_key_here
OPENAI_MODEL=gpt-6.1-sol
OPENAI_BASE_URL=https://api.openai.com/v1
LLM_TEMPERATURE=1
LLM_TIMEOUT=20
LLM_FINDING_POLICY=veto_only
LLM_AGREEMENT_RUNS=3
LLM_AGREEMENT_QUORUM=2

BLOCKCHAIN_RPC_URL=https://ethereum.publicnode.com
ETHERSCAN_API_KEY=your_etherscan_key_here
ETHERSCAN_API_URL=https://api.etherscan.io/api
```

You can also export them directly in the shell:

```bash
export LLM_PROVIDER=openai
export OPENAI_API_KEY="your_api_key_here"
export OPENAI_MODEL="gpt-6.1-sol"
export OPENAI_BASE_URL="https://api.openai.com/v1"
export LLM_TEMPERATURE=1
export LLM_TIMEOUT=20
export LLM_FINDING_POLICY=veto_only
export LLM_AGREEMENT_RUNS=3
export LLM_AGREEMENT_QUORUM=2
export BLOCKCHAIN_RPC_URL="https://ethereum.publicnode.com"
export ETHERSCAN_API_KEY="your_etherscan_key_here"
export ETHERSCAN_API_URL="https://api.etherscan.io/api"
```

## Usage

```bash
PYTHONPATH=src python -c "from agentic_vuln_detector import scan_contract; print(scan_contract('pragma solidity ^0.8.0; contract Test { function x() public { } }'))"
```

## Run tests

```bash
PYTHONPATH=src python -m pytest -q
```

## Run with no API key

If you do not set `OPENAI_API_KEY`, the project still works in local heuristic mode without making any LLM API calls.
