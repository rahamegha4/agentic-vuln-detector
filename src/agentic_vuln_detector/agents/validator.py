from ..agent import validate_findings
from .base import AgentContext, BaseAgent


class ValidationAgent(BaseAgent):
    name = "validator"

    def run(self, context: AgentContext) -> AgentContext:
        context.findings = validate_findings(context.findings, context.contract_source)
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
