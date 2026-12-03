from ..models import Finding
from .base import AgentContext, BaseAgent


class AccessControlAgent(BaseAgent):
    name = "access_control"

    def run(self, context: AgentContext) -> AgentContext:
        graph = context.metadata.get("graph")
        if graph is None:
            raise ValueError("GraphAgent must run before AccessControlAgent")

        # Core detection is the single source of access-control findings.
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
