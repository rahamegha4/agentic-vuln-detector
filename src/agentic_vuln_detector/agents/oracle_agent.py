from ..models import Finding
from .base import AgentContext, BaseAgent


class OracleRiskAgent(BaseAgent):
    name = "oracle"

    def run(self, context: AgentContext) -> AgentContext:
        graph = context.metadata.get("graph")
        if graph is None:
            raise ValueError("GraphAgent must run before OracleRiskAgent")

        # Core detection owns precision-controlled time-manipulation findings.
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
