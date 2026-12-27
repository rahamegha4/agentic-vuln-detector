from __future__ import annotations

from typing import Iterable, List, Optional

from .agents import (
    AccessControlAgent,
    AgentContext,
    ArithmeticAgent,
    DetectionAgent,
    GraphAgent,
    LLMAgreementAgent,
    OracleRiskAgent,
    ParserAgent,
    PlanningAgent,
    ReasonerAgent,
    ReentrancyAgent,
    ReportingAgent,
    ValidationAgent,
)


class SecurityOrchestrator:
    def __init__(self, agents: Optional[Iterable[object]] = None):
        self.agents: List[object] = list(agents) if agents is not None else [
            PlanningAgent(),
            ParserAgent(),
            GraphAgent(),
            DetectionAgent(),
            ReentrancyAgent(),
            AccessControlAgent(),
            ArithmeticAgent(),
            OracleRiskAgent(),
            ValidationAgent(),
            LLMAgreementAgent(),
            ReasonerAgent(),
            ReportingAgent(),
        ]

    def run(self, contract_source: str):
        context = AgentContext(contract_source=contract_source)

        for agent in self.agents:
            context = agent.run(context)

        return context.report


__all__ = ["SecurityOrchestrator"]
