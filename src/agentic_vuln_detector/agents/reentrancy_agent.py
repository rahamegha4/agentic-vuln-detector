from ..models import Finding
from .base import AgentContext, BaseAgent


class ReentrancyAgent(BaseAgent):
    name = "reentrancy"

    def run(self, context: AgentContext) -> AgentContext:
        graph = context.metadata.get("graph")
        if graph is None:
            raise ValueError("GraphAgent must run before ReentrancyAgent")

        # Core detection is the single source of reentrancy findings.
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
