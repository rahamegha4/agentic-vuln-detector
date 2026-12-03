from ..detectors import detect_contract_vulnerabilities
from ..scoring import score_findings
from .base import AgentContext, BaseAgent


class DetectionAgent(BaseAgent):
    name = "detector"

    def run(self, context: AgentContext) -> AgentContext:
        contract = context.metadata.get("contract")
        if contract is None:
            raise ValueError("ParserAgent must run before DetectionAgent")

        findings = detect_contract_vulnerabilities(contract)
        findings = score_findings(findings)
        context.findings = findings
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
