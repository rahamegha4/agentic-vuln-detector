import json
import re
import time
from typing import Any, Dict
from urllib import error, request

from .config import get_llm_config
from .models import Finding


def _strip_solidity_comments(source: str) -> str:
    chars = list(source)
    i = 0
    state = "code"
    while i < len(chars):
        if state == "code":
            if chars[i:i + 2] == ["/", "/"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "line"
                continue
            if chars[i:i + 2] == ["/", "*"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "block"
                continue
            if chars[i] in ('"', "'"):
                state = "string_" + chars[i]
        elif state in ('string_"', "string_'"):
            quote = state[-1]
            if chars[i] == "\\" and i + 1 < len(chars):
                i += 2
                continue
            if chars[i] == quote:
                state = "code"
        elif state == "line":
            if chars[i] == "\n":
                state = "code"
            else:
                chars[i] = " "
        elif state == "block":
            if chars[i:i + 2] == ["*", "/"]:
                chars[i] = chars[i + 1] = " "
                i += 2
                state = "code"
                continue
            if chars[i] != "\n":
                chars[i] = " "
        i += 1
    return "".join(chars)


class LLMReasoner:
    def __init__(self, api_key: str | None = None, model: str | None = None, base_url: str | None = None):
        config = get_llm_config()
        self.api_key = api_key or config.api_key
        self.model = model or config.model
        self.base_url = base_url or config.base_url
        self.temperature = config.temperature
        self.timeout = config.timeout
        self.last_used_fallback = False

    def detect_findings(self, contract_source: str, retries: int = 2) -> tuple[list[Finding], bool]:
        """Independently detect findings from source without seeing EviGate candidates.

        A successful empty result is a valid run. Any request/format failure is
        reported as unsuccessful so the agreement filter can retain all
        deterministic candidates rather than treating an outage as a veto.
        """
        if not self.api_key:
            return [], False

        clean_source = _strip_solidity_comments(contract_source)
        payload = {
            "model": self.model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a careful Solidity smart-contract security auditor. Return only valid JSON. "
                        "Do not infer vulnerabilities from comments; inspect executable Solidity code. "
                        "Report only concrete findings with category, severity, function, line_start, line_end, "
                        "confidence from 0 to 1, and concise evidence. Categories: Reentrancy, AccessControl, "
                        "Arithmetic, ExternalCall, OracleRisk. If there are no findings, return {\"findings\": []}."
                    ),
                },
                {
                    "role": "user",
                    "content": "Audit this Solidity source. Use 1-based source lines.\n\n" + clean_source,
                },
            ],
            "temperature": 1 if "gpt-6.1-sol" in (self.model or "").lower() else self.temperature,
            "max_completion_tokens": 2500,
        }
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        for attempt in range(retries + 1):
            req = request.Request(
                f"{self.base_url}/chat/completions",
                data=json.dumps(payload).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            try:
                with request.urlopen(req, timeout=max(self.timeout, 60)) as response:
                    body = json.loads(response.read().decode("utf-8"))
                content = body["choices"][0]["message"]["content"].strip()
                if content.startswith("```"):
                    content = content.strip("`").strip()
                    if content.lower().startswith("json"):
                        content = content[4:].strip()
                parsed = json.loads(content)
                entries = parsed.get("findings") if isinstance(parsed, dict) else None
                if not isinstance(entries, list):
                    raise ValueError("LLM response is missing a findings list")
                category_map = {
                    "reentrancy": "Reentrancy",
                    "accesscontrol": "AccessControl",
                    "access_control": "AccessControl",
                    "arithmetic": "Arithmetic",
                    "externalcall": "ExternalCall",
                    "external_call": "ExternalCall",
                    "unchecked_low_level_calls": "ExternalCall",
                    "oraclerisk": "OracleRisk",
                    "oracle_risk": "OracleRisk",
                    "time_manipulation": "OracleRisk",
                }
                findings = []
                for entry in entries:
                    if not isinstance(entry, dict):
                        raise ValueError("LLM finding entry is not an object")
                    category = str(entry.get("category", "")).replace(" ", "").lower()
                    finding_type = category_map.get(category)
                    if finding_type is None:
                        continue
                    confidence = float(entry.get("confidence", 0.5))
                    line_start = max(1, int(entry.get("line_start", 1)))
                    line_end = max(line_start, int(entry.get("line_end", line_start)))
                    raw_evidence = entry.get("evidence", [])
                    if isinstance(raw_evidence, str):
                        raw_evidence = [raw_evidence]
                    findings.append(Finding(
                        type=finding_type,
                        severity=str(entry.get("severity", "Medium")),
                        score=max(0.0, min(5.0, confidence * 5)),
                        confidence=max(0.0, min(1.0, confidence)),
                        function=str(entry.get("function", "")),
                        line_start=line_start,
                        line_end=line_end,
                        evidence=[str(value) for value in raw_evidence],
                    ))
                return findings, True
            except (error.URLError, TimeoutError, KeyError, ValueError, TypeError, json.JSONDecodeError):
                if attempt == retries:
                    return [], False
                time.sleep(2 ** attempt)
        return [], False

    def _fallback_reasoning(self, finding: Dict[str, Any]) -> Dict[str, str]:
        kind = str(finding.get("type", "Unknown"))
        function = str(finding.get("function") or "unknown")
        start = int(finding.get("line_start") or 0)
        end = int(finding.get("line_end") or start)
        if start and end and start != end:
            line_reference = f"source lines {start}-{end}"
        elif start:
            line_reference = f"source line {start}"
        else:
            line_reference = "the reported source location"
        summary = (
            f"{kind} finding in function {function} at {line_reference}. "
            f"The detector evidence is: {', '.join(finding.get('evidence', [])) or 'a category-specific security pattern'}."
        )
        recommendations = {
            "Reentrancy": (
                "Apply checks-effects-interactions: validate authorization and balances, update state before the external call, "
                "and add a reentrancy guard on sensitive entry points where appropriate."
            ),
            "AccessControl": (
                "Restrict privileged functions with explicit owner or role-based authorization, validate role changes, "
                "and test unauthorized callers against every privileged entry point."
            ),
            "Arithmetic": (
                "Use checked arithmetic (or SafeMath for older Solidity versions), validate operand bounds before state updates, "
                "and test zero, boundary, overflow, and underflow cases."
            ),
            "ExternalCall": (
                "Check the low-level call or send success result and revert on failure; validate token return values, "
                "use SafeERC20 where applicable, and update accounting consistently with successful transfers."
            ),
            "OracleRisk": (
                "Use a manipulation-resistant oracle or suitable TWAP, validate freshness and price bounds, "
                "and reject stale or deviating observations before sensitive decisions."
            ),
        }
        return {
            "summary": summary,
            "exploit_scenario": (
                f"An attacker may trigger the risky path in {function} near {line_reference}; "
                "impact depends on reachable state changes and surrounding checks."
            ),
            "recommendation": recommendations.get(kind, "Validate the affected input and enforce category-appropriate safeguards."),
        }

    def _build_prompt(self, finding: Dict[str, Any]) -> str:
        severity = finding.get("severity", "Unknown")
        function = finding.get("function", "unknown")
        evidence = ", ".join(finding.get("evidence", [])) or "general security pattern"
        line_start = int(finding.get("line_start") or 0)
        line_end = int(finding.get("line_end") or line_start)
        location = f"lines {line_start}-{line_end}" if line_start != line_end else f"line {line_start}"
        return (
            f"You are a blockchain security analyst. Analyze this Solidity finding: "
            f"type={finding.get('type', 'Unknown')}, severity={severity}, function={function}, source_location={location}, "
            f"evidence={evidence}. Explain the likely attack path in plain English and give concise corrective actions. "
            f"Explicitly cite {location} in the summary or exploit scenario. Do not invent other function or variable names. "
            "Return valid JSON with keys: summary, exploit_scenario, recommendation."
        )

    def _parse_response(self, message: str) -> Dict[str, str]:
        text = message.strip()
        if text.startswith("```"):
            text = text.strip("`")
            if text.lower().startswith("json"):
                text = text[4:].strip()
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return {
                    "summary": str(parsed.get("summary") or "High-risk issue detected."),
                    "exploit_scenario": str(parsed.get("exploit_scenario") or "Exploit path not provided."),
                    "recommendation": str(parsed.get("recommendation") or "Apply code-level hardening and validation."),
                }
        except json.JSONDecodeError:
            pass
        return {
            "summary": text[:300] or "High-risk issue detected.",
            "exploit_scenario": "The contract may be exploited if an attacker reaches the vulnerable execution path.",
            "recommendation": "Apply strict validation and reduce trust in external calls and state transitions.",
        }

    def _build_payload(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        model_name = (self.model or "").lower()
        temperature = self.temperature
        if "gpt-6.1-sol" in model_name:
            temperature = 1

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": "You are a careful blockchain security analyst. Return JSON only."},
                {"role": "user", "content": self._build_prompt(finding)},
            ],
            "temperature": temperature,
            "max_completion_tokens": 512,
        }

        if "gpt-6.1-sol" not in model_name and temperature == 0:
            payload["temperature"] = 1

        return payload

    def generate_reasoning(self, finding: Dict[str, Any]) -> Dict[str, str]:
        if not self.api_key:
            self.last_used_fallback = True
            return self._fallback_reasoning(finding)

        payload = self._build_payload(finding)

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        try:
            req = request.Request(
                f"{self.base_url}/chat/completions",
                data=json.dumps(payload).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            with request.urlopen(req, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
            message = body["choices"][0]["message"]["content"]
            self.last_used_fallback = False
            return self._parse_response(message)
        except (error.URLError, KeyError, ValueError, TypeError):
            self.last_used_fallback = True
            return self._fallback_reasoning(finding)
