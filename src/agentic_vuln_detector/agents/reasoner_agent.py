from ..reasoning import LLMReasoner
from .base import AgentContext, BaseAgent


class ReasonerAgent(BaseAgent):
    name = "reasoner"

    def __init__(self):
        self.reasoner = LLMReasoner()

    def _build_exploit_path(self, finding):
        kind = finding.type

        if kind == "Reentrancy":
            return [
                "attacker calls the vulnerable function",
                "external call is made before internal state is updated",
                "fallback/reentrancy callback re-enters the function",
                "balance or state is drained before the original execution resumes",
            ]
        if kind == "AccessControl":
            return [
                "attacker invokes a privileged setter or ownership-changing function",
                "the function lacks a strict access control gate",
                "the caller can alter ownership or authorization state",
                "unauthorized control is gained over critical contract logic",
            ]
        if kind == "Arithmetic":
            return [
                "attacker supplies values that trigger unchecked arithmetic",
                "the contract updates a balance or counter without safe guards",
                "overflow or underflow changes state unexpectedly",
                "resulting state corruption can be exploited for value manipulation",
            ]
        if kind == "OracleRisk":
            return [
                "attacker manipulates price or time-dependent inputs",
                "the contract relies on external data without robust validation",
                "a crafted input shifts protocol logic in the attacker’s favor",
                "execution path becomes economically exploitable",
            ]
        return [
            "attacker triggers the risky contract path",
            "execution reaches the sensitive condition identified by the scanner",
            "the vulnerable state transition can be abused for unintended behavior",
            "the contract outcome diverges from expected safety assumptions",
        ]

    def run(self, context: AgentContext) -> AgentContext:
        for finding in context.findings:
            finding.exploit_path = self._build_exploit_path(finding)
            finding.reasoning = self.reasoner.generate_reasoning(
                {
                    "type": finding.type,
                    "severity": finding.severity,
                    "function": finding.function,
                    "evidence": finding.evidence,
                    "line_start": finding.line_start,
                    "line_end": finding.line_end,
                }
            )
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
