import json
from typing import Any, Dict
from urllib import error, request

from .config import get_llm_config


class LLMReasoner:
    def __init__(self, api_key: str | None = None, model: str | None = None, base_url: str | None = None):
        config = get_llm_config()
        self.api_key = api_key or config.api_key
        self.model = model or config.model
        self.base_url = base_url or config.base_url
        self.temperature = config.temperature
        self.timeout = config.timeout

    def _fallback_reasoning(self, finding: Dict[str, Any]) -> Dict[str, str]:
        summary = (
            f"{finding['type']} is present in function {finding.get('function', 'unknown')} and the code evidence "
            f"matches a security pattern. The patterns {', '.join(finding.get('evidence', [])) or 'in the function body'} "
            "indicate a plausible exploit path."
        )
        recommendation = (
            "Apply strict validation, isolate external calls, and update state before or after the critical call in a way "
            "that prevents re-entrancy or unauthorized control."
        )
        return {
            "summary": summary,
            "exploit_scenario": "An attacker can trigger the risky path and cause the contract to execute unsafe logic before expected state checks complete.",
            "recommendation": recommendation,
        }

    def _build_prompt(self, finding: Dict[str, Any]) -> str:
        severity = finding.get("severity", "Unknown")
        function = finding.get("function", "unknown")
        evidence = ", ".join(finding.get("evidence", [])) or "general security pattern"
        return (
            f"You are a blockchain security analyst. Analyze this Solidity finding: "
            f"type={finding.get('type', 'Unknown')}, severity={severity}, function={function}, "
            f"evidence={evidence}. Explain the likely attack path in plain English and give concise corrective actions. "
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
            return self._parse_response(message)
        except (error.URLError, KeyError, ValueError, TypeError):
            return self._fallback_reasoning(finding)
