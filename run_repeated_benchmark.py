import json
import os
import re
import shutil
import subprocess
import time
import argparse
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


def atomic_write_json(path: Path, payload: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    temporary.replace(path)


def detect_compiler(source: str):
    pragmas = re.findall(r"pragma\s+solidity\s+([^;]+);", source)
    if not pragmas:
        return None
    exact = sorted({version for text in pragmas for version in re.findall(r"(?:^|\s)=\s*([0-9]+\.[0-9]+\.[0-9]+)", text)}, key=lambda v: tuple(map(int, v.split('.'))))
    if exact:
        return exact[-1]
    lower_bounds = []
    for text in pragmas:
        matches = re.findall(r"(?:\^|>=|>|~)\s*([0-9]+\.[0-9]+\.[0-9]+)", text)
        if matches:
            lower_bounds.extend(matches)
            continue
        plain = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", text)
        if plain:
            lower_bounds.append(plain.group(1))
    if lower_bounds:
        return max(lower_bounds, key=lambda v: tuple(map(int, v.split('.'))))
    return None


def prepare_slither_target(source_path: Path, contract_name: str, address: str) -> Path:
    """Return a compilable source unit, unpacking Etherscan Standard JSON bundles."""
    raw_source = source_path.read_text(encoding="utf-8")
    if not raw_source.startswith("{{"):
        return source_path
    payload = json.loads(raw_source[1:-1])
    sources = payload.get("sources") or {}
    project_dir = SOURCE_DIR / f"{address}_project"
    project_dir.mkdir(parents=True, exist_ok=True)
    for source_name, source_data in sources.items():
        if not isinstance(source_data, dict) or not isinstance(source_data.get("content"), str):
            continue
        relative = Path(source_name)
        if relative.is_absolute() or ".." in relative.parts:
            continue
        target = project_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source_data["content"], encoding="utf-8")

    entrypoints = {
        "Uniswap V3 Router": "contracts/SwapRouter.sol",
        "AAVE": "contracts/token/AaveToken.sol",
    }
    entrypoint = entrypoints.get(contract_name)
    if entrypoint:
        candidate = project_dir / entrypoint
        if candidate.exists():
            return candidate
    candidates = sorted(project_dir.rglob("*.sol"))
    symbol = re.sub(r"[^A-Za-z0-9]", "", contract_name).lower()
    matching = [p for p in candidates if symbol and symbol in p.stem.lower()]
    if matching:
        return matching[0]
    raise FileNotFoundError(f"Could not identify a main Solidity source unit for {contract_name} ({address}).")


def run_framework():
    os.chdir(ROOT)
    validator = LiveContractValidator()
    iterations = []
    source_map = {}
    checkpoint_path = OUT / "framework_repeated_progress.json"
    if checkpoint_path.exists():
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        iterations = checkpoint.get("iterations", [])
        source_map = checkpoint.get("source_map", {})

    for iteration in range(1, 4):
        records = list(iterations[iteration - 1].get("records", [])) if iteration <= len(iterations) else []
        successful_statuses = {"ok", "no_code", "bytecode_only"}
        if iteration <= len(iterations) and len(records) == len(ADDRESSES) and all(record.get("status") in successful_statuses for record in records):
            continue
        completed_addresses = {record.get("address") for record in records if record.get("status") in successful_statuses}
        for name, address in ADDRESSES:
            if address in completed_addresses:
                continue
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
                "findings": findings,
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
            checkpoint_iterations = list(iterations)
            current_iteration = {"iteration": iteration, "records": records}
            if iteration <= len(checkpoint_iterations):
                checkpoint_iterations[iteration - 1] = current_iteration
            else:
                checkpoint_iterations.append(current_iteration)
            checkpoint_data = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "iterations": checkpoint_iterations,
                "source_map": source_map,
            }
            atomic_write_json(checkpoint_path, checkpoint_data)
        run_data = {"iteration": iteration, "records": records}
        if iteration <= len(iterations):
            iterations[iteration - 1] = run_data
        else:
            iterations.append(run_data)
        atomic_write_json(checkpoint_path, {"generated_at": datetime.now(timezone.utc).isoformat(), "iterations": iterations, "source_map": source_map})

    # Aggregate repeated statistics.
    aggregate = []
    for name, address in ADDRESSES:
        run_records = [next(r for r in it["records"] if r["address"] == address) for it in iterations]
        vals = [
            next(r["finding_count"] for r in it["records"] if r["address"] == address)
            for it in iterations
        ]
        mean = sum(vals) / len(vals)
        variance = sum((v - mean) ** 2 for v in vals) / len(vals)
        std = variance ** 0.5
        statuses = [next(r["status"] for r in it["records"] if r["address"] == address) for it in iterations]
        finding_sets = []
        finding_catalog = {}
        for record in run_records:
            identities = set()
            for finding in record.get("findings", []):
                identity = (
                    finding.get("type"),
                    finding.get("function"),
                    int(finding.get("line_start", 0)),
                    int(finding.get("line_end", finding.get("line_start", 0))),
                )
                identities.add(identity)
                finding_catalog[identity] = finding
            finding_sets.append(identities)
        union = set.union(*finding_sets) if finding_sets else set()
        intersection = set.intersection(*finding_sets) if finding_sets else set()
        repeatability = len(intersection) / len(union) if union else 1.0
        aggregate.append({
            "contract": name,
            "address": address,
            "iterations": vals,
            "mean_findings": round(mean, 3),
            "std_findings": round(std, 3),
            "status_consistency": len(set(statuses)) == 1,
            "finding_repeatability_jaccard": round(repeatability, 4),
            "stable_finding_count": len(intersection),
            "union_finding_count": len(union),
            "finding_frequency": [
                {
                    "type": identity[0],
                    "function": identity[1],
                    "line_start": identity[2],
                    "line_end": identity[3],
                    "runs_detected": sum(identity in observed for observed in finding_sets),
                    "finding": finding_catalog[identity],
                }
                for identity in sorted(union, key=lambda x: (str(x[0]), str(x[1]), x[2], x[3]))
            ],
        })

    framework = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "iterations": iterations,
        "aggregate": aggregate,
        "source_map": source_map,
    }
    atomic_write_json(OUT / "framework_repeated.json", framework)
    return framework


def run_slither(framework):
    results = []
    solc_select = shutil.which("solc-select")
    local_solc_shim = Path.home() / ".local" / "bin" / "solc"
    solc_shim = str(local_solc_shim) if local_solc_shim.exists() else shutil.which("solc")
    if not solc_select or not solc_shim:
        raise RuntimeError("Slither live baseline requires solc-select and its solc shim on PATH.")
    installed_text = subprocess.run([solc_select, "versions"], capture_output=True, text=True, check=True).stdout
    installed = set(re.findall(r"(?m)^\s*(\d+\.\d+\.\d+)", installed_text))
    current_match = re.search(r"(\d+\.\d+\.\d+) \(current", installed_text)
    original_version = current_match.group(1) if current_match else None
    for name, address in ADDRESSES:
        source_path = SOURCE_DIR / f"{address}.sol"
        if not source_path.exists():
            results.append({"contract": name, "address": address, "status": "no_source", "finding_count": 0})
            continue
        try:
            slither_target = prepare_slither_target(source_path, name, address)
        except (json.JSONDecodeError, OSError, FileNotFoundError) as exc:
            results.append({"contract": name, "address": address, "status": "source_package_error", "finding_count": 0, "error": str(exc)})
            continue
        source = slither_target.read_text(encoding="utf-8")
        version = detect_compiler(source)
        selected_version = version or "0.8.17"
        if selected_version not in installed:
            install = subprocess.run([solc_select, "install", selected_version], capture_output=True, text=True)
            if install.returncode != 0:
                results.append({"contract": name, "address": address, "status": "compiler_unavailable", "compiler": selected_version, "compiler_selection": "solc-select", "finding_count": 0, "error": install.stderr[-1000:]})
                continue
            installed.add(selected_version)
        select = subprocess.run([solc_select, "use", selected_version], capture_output=True, text=True)
        if select.returncode != 0:
            results.append({"contract": name, "address": address, "status": "compiler_selection_failed", "compiler": selected_version, "compiler_selection": "solc-select", "finding_count": 0, "error": select.stderr[-1000:]})
            continue
        json_out = OUT / f"slither_{address}.json"
        log_out = OUT / f"slither_{address}.log"
        json_out.unlink(missing_ok=True)
        cmd = ["slither", str(slither_target), "--solc", solc_shim, "--json", str(json_out)]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            log_out.write_text(proc.stderr + proc.stdout, encoding="utf-8")
        except subprocess.TimeoutExpired:
            results.append({"contract": name, "address": address, "status": "timeout", "compiler": selected_version, "compiler_selection": "solc-select", "finding_count": 0})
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
        if proc.returncode != 0 and not json_out.exists():
            results.append({
                "contract": name,
                "address": address,
                "status": "analysis_failed",
                "compiler": selected_version,
                "compiler_selection": "solc-select",
                "compiler_from_pragma": version,
                "finding_count": 0,
                "return_code": proc.returncode,
            })
            continue
        results.append({
            "contract": name,
            "address": address,
            "status": "findings" if count else ("ok" if proc.returncode == 0 else "completed_with_warning"),
            "compiler": selected_version,
            "compiler_selection": "solc-select",
            "compiler_from_pragma": version,
            "compiler_fallback_used": version is None,
            "finding_count": count,
            "unique_checks": checks,
            "return_code": proc.returncode,
        })
    if original_version:
        subprocess.run([solc_select, "use", original_version], capture_output=True, text=True)
    atomic_write_json(OUT / "slither_comparison.json", results)
    return results


def run_mythril(framework):
    results = []
    myth = str(Path.home() / ".local" / "venvs" / "mythril" / "bin" / "myth")
    if not Path(myth).exists():
        myth = "myth"
    execution_timeout = 300
    process_timeout = 360
    max_depth = 22
    settings = {"execution_timeout_seconds": execution_timeout, "process_timeout_seconds": process_timeout, "max_depth": max_depth, "transaction_count": 1, "dependency_pruning": False, "onchain_data": False}
    for item_number, (name, address) in enumerate(ADDRESSES, start=1):
        print(f"[Mythril live] {item_number}/{len(ADDRESSES)} {name}", flush=True)
        source_path = SOURCE_DIR / f"{address}.sol"
        if not source_path.exists():
            results.append({"contract": name, "address": address, "status": "no_source", "finding_count": 0, "settings": settings})
            atomic_write_json(OUT / "mythril_live_progress.json", {"completed": len(results), "total": len(ADDRESSES), "settings": settings, "results": results})
            continue
        try:
            analysis_source = prepare_slither_target(source_path, name, address)
        except (json.JSONDecodeError, OSError, FileNotFoundError) as exc:
            results.append({"contract": name, "address": address, "status": "source_package_error", "finding_count": 0, "error": str(exc), "settings": settings})
            atomic_write_json(OUT / "mythril_live_progress.json", {"completed": len(results), "total": len(ADDRESSES), "settings": settings, "results": results})
            continue
        source = analysis_source.read_text(encoding="utf-8")
        version = detect_compiler(source)
        if not version:
            results.append({"contract": name, "address": address, "status": "compiler_unknown", "finding_count": 0, "settings": settings})
            atomic_write_json(OUT / "mythril_live_progress.json", {"completed": len(results), "total": len(ADDRESSES), "settings": settings, "results": results})
            continue
        json_out = OUT / f"mythril_{address}.json"
        cmd = [
            myth, "analyze", str(analysis_source), "--solv", version,
            "-o", "json", "--execution-timeout", str(execution_timeout), "--max-depth", str(max_depth),
            "-t", "1", "--disable-dependency-pruning", "--no-onchain-data",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=process_timeout)
        except subprocess.TimeoutExpired:
            results.append({"contract": name, "address": address, "status": "timeout", "compiler": version, "finding_count": 0, "settings": settings})
            atomic_write_json(OUT / "mythril_live_progress.json", {"completed": len(results), "total": len(ADDRESSES), "settings": settings, "results": results})
            continue
        except FileNotFoundError as exc:
            results.append({"contract": name, "address": address, "status": "tool_unavailable", "compiler": version, "finding_count": 0, "error": str(exc), "settings": settings})
            atomic_write_json(OUT / "mythril_live_progress.json", {"completed": len(results), "total": len(ADDRESSES), "settings": settings, "results": results})
            break
        json_out.write_text(proc.stdout, encoding="utf-8")
        try:
            data = json.loads(proc.stdout)
            issues = data.get("issues", [])
            count = len(issues)
            checks = sorted(set(i.get("title") or i.get("swc-id") or i.get("type") for i in issues if i))
            findings = [{"title": i.get("title"), "swc_id": i.get("swc-id"), "function": i.get("function"), "line": i.get("lineno") or i.get("line"), "severity": i.get("severity")} for i in issues]
        except Exception:
            count = 0
            checks = []
            findings = []
        results.append({
            "contract": name,
            "address": address,
            "status": "ok" if proc.returncode == 0 else "completed_with_warning",
            "compiler": version,
            "finding_count": count,
            "findings": findings,
            "unique_checks": checks,
            "return_code": proc.returncode,
            "settings": settings,
        })
        atomic_write_json(OUT / "mythril_live_progress.json", {"completed": len(results), "total": len(ADDRESSES), "settings": settings, "results": results})
    atomic_write_json(OUT / "mythril_comparison.json", results)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--slither-only", action="store_true", help="Rerun Slither on cached live-contract sources only")
    parser.add_argument("--mythril-only", action="store_true", help="Rerun Mythril on cached live-contract sources only")
    parser.add_argument("--framework-only", action="store_true", help="Run only the three framework live iterations and checkpoint per contract")
    parser.add_argument("--preflight", action="store_true", help="Check tool and RPC/explorer configuration without making network requests")
    args = parser.parse_args()
    if args.preflight:
        env_file = ROOT / ".env"
        file_values = {}
        if env_file.exists():
            for line in env_file.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                name, value = stripped.split("=", 1)
                file_values[name.strip()] = value.strip().strip("\"'")
        configured = {name: bool(os.environ.get(name) or file_values.get(name)) for name in ("BLOCKCHAIN_RPC_URL", "ETHERSCAN_API_KEY")}
        missing = [name for name, present in configured.items() if not present]
        tools = {name: shutil.which(name) for name in ("solc-select", "slither", "solc")}
        print(json.dumps({"missing_environment_variables": missing, "tools": tools, "rpc_configured": configured["BLOCKCHAIN_RPC_URL"], "explorer_key_configured": configured["ETHERSCAN_API_KEY"]}, indent=2))
        raise SystemExit(1 if missing else 0)
    if args.framework_only:
        framework = run_framework()
        print(json.dumps({"iterations": len(framework["iterations"]), "aggregate": framework["aggregate"]}, indent=2))
        raise SystemExit(0)
    if args.slither_only:
        framework = json.loads((OUT / "framework_repeated.json").read_text(encoding="utf-8"))
        slither = run_slither(framework)
        print(json.dumps({"contracts": len(slither), "results": slither}, indent=2))
        raise SystemExit(0)
    if args.mythril_only:
        framework = json.loads((OUT / "framework_repeated.json").read_text(encoding="utf-8"))
        mythril = run_mythril(framework)
        print(json.dumps({"contracts": len(mythril), "settings": mythril[0].get("settings") if mythril else {}, "results": mythril}, indent=2))
        raise SystemExit(0)
    framework = run_framework()
    slither = run_slither(framework)
    mythril = run_mythril(framework)
    combined = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "framework": framework["aggregate"],
        "slither": slither,
        "mythril": mythril,
    }
    atomic_write_json(OUT / "comparative_analysis.json", combined)
    print(json.dumps(combined, indent=2))
