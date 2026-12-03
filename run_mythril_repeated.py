import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
import re

ROOT = Path(".").resolve()
OUT = ROOT / "repeated_benchmark"
SOURCE_DIR = OUT / "sources"
MYTH = "/tmp/mythril-env/bin/myth"

framework = json.loads((OUT / "framework_repeated.json").read_text())
records = framework["aggregate"]


def detect_compiler(source):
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
        return caret.group(1)
    range_match = re.search(r">=\s*([0-9]+\.[0-9]+\.[0-9]+)", text)
    if range_match:
        return range_match.group(1)
    return None


results = []
for item in records:
    name = item["contract"]
    address = item["address"]
    source_path = SOURCE_DIR / f"{address}.sol"
    if not source_path.exists():
        results.append({"contract": name, "address": address, "status": "no_source", "finding_count": 0})
        continue
    source = source_path.read_text(encoding="utf-8")
    version = detect_compiler(source)
    if not version:
        results.append({"contract": name, "address": address, "status": "compiler_unknown", "finding_count": 0})
        continue
    cmd = [MYTH, "analyze", str(source_path), "--solv", version, "-o", "json",
           "--execution-timeout", "30", "--max-depth", "5", "-t", "1",
           "--disable-dependency-pruning", "--no-onchain-data"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        results.append({"contract": name, "address": address, "status": "timeout", "compiler": version, "finding_count": 0})
        continue
    count = 0
    checks = []
    try:
        data = json.loads(proc.stdout)
        issues = data.get("issues", [])
        count = len(issues)
        checks = sorted(set(i.get("title") or i.get("swc-id") or i.get("type") for i in issues if i))
    except Exception:
        pass
    results.append({"contract": name, "address": address, "status": "ok" if proc.returncode == 0 else "completed_with_warning",
                   "compiler": version, "finding_count": count, "unique_checks": checks, "return_code": proc.returncode})

(OUT / "mythril_comparison.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
combined = {
    "generated_at": datetime.now(timezone.utc).isoformat(),
    "framework": framework["aggregate"],
    "slither": json.loads((OUT / "slither_comparison.json").read_text()),
    "mythril": results,
}
(OUT / "comparative_analysis.json").write_text(json.dumps(combined, indent=2), encoding="utf-8")
print(json.dumps(combined, indent=2))
