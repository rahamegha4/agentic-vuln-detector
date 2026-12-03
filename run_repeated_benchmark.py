import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from agentic_vuln_detector.live import LiveContractValidator

ADDRESSES = [
    ("WETH9", "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
    ("USDC", "0xA0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),
    ("DAI", "0x6B175474E89094C44Da98b954EedeAC495271d0F"),
    ("Uniswap V2 Router", "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D"),
    ("Uniswap V3 Router", "0xE592427A0AEce92De3Edee1F18E0157C05861564"),
    ("1inch Router v5", "0x1111111254EEB25477B68fb85Ed929f73A960582"),
    ("Uniswap V2 Factory", "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f"),
    ("Uniswap V2 Pair", "0xB4e16d0168e52d35CaCD2c6185b44281Ec28C9Dc"),
    ("UNI", "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984"),
    ("AAVE", "0x7Fc66500c84A76Ad7e9c93437bFc5Ac33E2DDaE9"),
    ("LINK", "0x514910771AF9Ca656af840dff83E8264EcF986CA"),
    ("SHIB", "0x95aD61b0a150d79219dCF64E1e6Cc01f0B64c4ce"),
    ("MKR", "0x9f8F72aA9304c8B593d555F12eF6589cC3A01A07"),
    ("CRV", "0xD533a949740bb3306d119CC777fa900ba034cd52"),
    ("SUSHI", "0x6B3595068778DD592e39A122f4f5a5cF09D4eE3F"),
    ("stETH", "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84"),
    ("WBTC", "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"),
    ("Compound cDAI", "0x5d3a536E4D6DbD6114cc1Ead35777bAB948E3643"),
    ("ENS", "0xC18360217D8F7Ab5e7c516566761ea12Ce7F9D9d"),
    ("Curve 3pool", "0xbEbc44782C7db0a1A60Cb6fe97d0b483032FF1C7"),
]

ROOT = Path(".").resolve()
OUT = ROOT / "repeated_benchmark"
OUT.mkdir(exist_ok=True)
SOURCE_DIR = OUT / "sources"
SOURCE_DIR.mkdir(exist_ok=True)


def detect_compiler(source: str):
    matches = re.findall(r"pragma\s+solidity\s+([^;]+);", source)
    if not matches:
        return None
    text = matches[0]
    exact = re.findall(r"=\s*([0-9]+\.[0-9]+\.[0-9]+)", text)
    if exact:
        return exact[0]
    plain = re.search(r"^\s*([0-9]+\.[0-9]+\.[0-9]+)", text)
    if plain:
        return plain.group(1)
    caret = re.search(r"\^\s*([0-9]+\.[0-9]+\.[0-9]+)", text)
    if caret:
        major_minor = caret.group(1)
        return {"0.4.18": "0.4.18", "0.5.16": "0.5.16", "0.4.24": "0.4.24"}.get(major_minor, major_minor)
    range_match = re.search(r">=\s*([0-9]+\.[0-9]+\.[0-9]+)", text)
    if range_match:
        return range_match.group(1)
    return None


def run_framework():
    os.chdir(ROOT)
    validator = LiveContractValidator()
    iterations = []
    source_map = {}

    for iteration in range(1, 4):
        records = []
        for name, address in ADDRESSES:
            started = time.monotonic()
            try:
                result = validator.validate_live_address(address)
            except Exception as exc:
                result = {"address": address, "status": "error", "error": str(exc)}
            elapsed = time.monotonic() - started

            analysis = result.get("analysis") or {}
            findings = analysis.get("findings") or []
            summary = analysis.get("scan_summary") or {}
            total = int(summary.get("total_findings", len(findings)))

            source = validator.fetch_verified_source(address)
            if source:
                src_path = SOURCE_DIR / f"{address}.sol"
                src_path.write_text(source, encoding="utf-8")
                source_map[address] = str(src_path)

            records.append({
                "contract": name,
                "address": address,
                "status": result.get("status"),
                "source_status": result.get("source_status"),
                "finding_count": total,
                "severity": {
                    "critical": int(summary.get("critical", 0)),
                    "high": int(summary.get("high", 0)),
                    "medium": int(summary.get("medium", 0)),
                    "low": int(summary.get("low", 0)),
                },
                "elapsed_seconds": round(elapsed, 3),
                "llm_reasoning_records": sum(1 for f in findings if f.get("reasoning")),
                "agents": analysis.get("agents", []),
                "workflow": analysis.get("workflow", []),
            })
        iterations.append({"iteration": iteration, "records": records})

    # Aggregate repeated statistics.
    aggregate = []
    for name, address in ADDRESSES:
        vals = [
            next(r["finding_count"] for r in it["records"] if r["address"] == address)
            for it in iterations
        ]
        mean = sum(vals) / len(vals)
        variance = sum((v - mean) ** 2 for v in vals) / len(vals)
        std = variance ** 0.5
        statuses = [next(r["status"] for r in it["records"] if r["address"] == address) for it in iterations]
        aggregate.append({
            "contract": name,
            "address": address,
            "iterations": vals,
            "mean_findings": round(mean, 3),
            "std_findings": round(std, 3),
            "status_consistency": len(set(statuses)) == 1,
        })

    framework = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "iterations": iterations,
        "aggregate": aggregate,
        "source_map": source_map,
    }
    (OUT / "framework_repeated.json").write_text(json.dumps(framework, indent=2), encoding="utf-8")
    return framework


def run_slither(framework):
    results = []
    solcx_dir = Path.home() / ".solcx"
    for name, address in ADDRESSES:
        source_path = SOURCE_DIR / f"{address}.sol"
        if not source_path.exists():
            results.append({"contract": name, "address": address, "status": "no_source", "finding_count": 0})
            continue
        source = source_path.read_text(encoding="utf-8")
        version = detect_compiler(source)
        solc_path = solcx_dir / f"solc-v{version}" if version else None
        if not solc_path or not solc_path.exists():
            results.append({"contract": name, "address": address, "status": "compiler_unavailable", "compiler": version, "finding_count": 0})
            continue
        json_out = OUT / f"slither_{address}.json"
        log_out = OUT / f"slither_{address}.log"
        cmd = ["slither", str(source_path), "--solc", str(solc_path), "--json", str(json_out)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            log_out.write_text(proc.stderr + proc.stdout, encoding="utf-8")
        except subprocess.TimeoutExpired:
            results.append({"contract": name, "address": address, "status": "timeout", "compiler": version, "finding_count": 0})
            continue
        count = 0
        checks = []
        if json_out.exists():
            try:
                data = json.loads(json_out.read_text())
                dets = data.get("results", {}).get("detectors", [])
                count = len(dets)
                checks = sorted(set(d.get("check") for d in dets if d.get("check")))
            except Exception:
                pass
        results.append({
            "contract": name,
            "address": address,
            "status": "ok" if count == 0 else "findings",
            "compiler": version,
            "finding_count": count,
            "unique_checks": checks,
            "return_code": proc.returncode,
        })
    (OUT / "slither_comparison.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def run_mythril(framework):
    results = []
    myth = "/tmp/mythril-env/bin/myth"
    if not Path(myth).exists():
        myth = "myth"
    for name, address in ADDRESSES:
        source_path = SOURCE_DIR / f"{address}.sol"
        if not source_path.exists():
            results.append({"contract": name, "address": address, "status": "no_source", "finding_count": 0})
            continue
        source = source_path.read_text(encoding="utf-8")
        version = detect_compiler(source)
        if not version:
            results.append({"contract": name, "address": address, "status": "compiler_unknown", "finding_count": 0})
            continue
        json_out = OUT / f"mythril_{address}.json"
        cmd = [
            myth, "analyze", str(source_path), "--solv", version,
            "-o", "json", "--execution-timeout", "45", "--max-depth", "5",
            "-t", "1", "--disable-dependency-pruning", "--no-onchain-data",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        except subprocess.TimeoutExpired:
            results.append({"contract": name, "address": address, "status": "timeout", "compiler": version, "finding_count": 0})
            continue
        try:
            data = json.loads(proc.stdout)
            issues = data.get("issues", [])
            count = len(issues)
            checks = sorted(set(i.get("title") or i.get("swc-id") or i.get("type") for i in issues if i))
        except Exception:
            count = 0
            checks = []
        results.append({
            "contract": name,
            "address": address,
            "status": "ok" if proc.returncode == 0 else "completed_with_warning",
            "compiler": version,
            "finding_count": count,
            "unique_checks": checks,
            "return_code": proc.returncode,
        })
    (OUT / "mythril_comparison.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    framework = run_framework()
    slither = run_slither(framework)
    mythril = run_mythril(framework)
    combined = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "framework": framework["aggregate"],
        "slither": slither,
        "mythril": mythril,
    }
    (OUT / "comparative_analysis.json").write_text(json.dumps(combined, indent=2), encoding="utf-8")
    print(json.dumps(combined, indent=2))
