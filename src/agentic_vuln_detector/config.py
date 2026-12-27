import os
from dataclasses import dataclass


@dataclass(frozen=True)
class LLMConfig:
    provider: str = "openai"
    api_key: str = ""
    model: str = "gpt-6.1-sol"
    base_url: str = "https://api.openai.com/v1"
    temperature: float = 1.0
    timeout: int = 20
    finding_policy: str = "veto_only"
    agreement_runs: int = 3
    agreement_quorum: int = 2


def get_llm_config() -> LLMConfig:
    finding_policy = os.getenv("LLM_FINDING_POLICY", "veto_only").strip().lower()
    if finding_policy != "veto_only":
        raise ValueError("LLM_FINDING_POLICY must be 'veto_only'; the LLM cannot add findings")
    if int(os.getenv("LLM_AGREEMENT_RUNS", "3")) != 3 or int(os.getenv("LLM_AGREEMENT_QUORUM", "2")) != 2:
        raise ValueError("The frozen agreement policy requires exactly 3 LLM runs and a 2-of-3 quorum")
    return LLMConfig(
        provider=os.getenv("LLM_PROVIDER", "openai").lower(),
        api_key=os.getenv("OPENAI_API_KEY", ""),
        model=os.getenv("OPENAI_MODEL", "gpt-6.1-sol"),
        base_url=os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1"),
        temperature=float(os.getenv("LLM_TEMPERATURE", "1.0")),
        timeout=int(os.getenv("LLM_TIMEOUT", "20")),
        finding_policy=finding_policy,
    )


__all__ = ["LLMConfig", "get_llm_config"]
