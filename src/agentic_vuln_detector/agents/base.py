from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class AgentContext:
    contract_source: str = ""
    contract_name: str = "UnknownContract"
    functions: List[Any] = field(default_factory=list)
    findings: List[Any] = field(default_factory=list)
    agents: List[str] = field(default_factory=list)
    workflow: List[str] = field(default_factory=list)
    report: Optional[Dict[str, Any]] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class BaseAgent:
    name: str = "base-agent"

    def run(self, context: AgentContext) -> AgentContext:
        raise NotImplementedError
