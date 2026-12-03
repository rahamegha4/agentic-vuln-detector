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


def get_llm_config() -> LLMConfig:
    return LLMConfig(
        provider=os.getenv("LLM_PROVIDER", "openai").lower(),
        api_key=os.getenv("OPENAI_API_KEY", ""),
        model=os.getenv("OPENAI_MODEL", "gpt-6.1-sol"),
        base_url=os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1"),
        temperature=float(os.getenv("LLM_TEMPERATURE", "1.0")),
        timeout=int(os.getenv("LLM_TIMEOUT", "20")),
    )


__all__ = ["LLMConfig", "get_llm_config"]
