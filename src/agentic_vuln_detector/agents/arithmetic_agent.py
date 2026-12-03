from ..models import Finding
from .base import AgentContext, BaseAgent


class ArithmeticAgent(BaseAgent):
    name = "arithmetic"

    def run(self, context: AgentContext) -> AgentContext:
        graph = context.metadata.get("graph")
        if graph is None:
            raise ValueError("GraphAgent must run before ArithmeticAgent")

        # Core detection remains the single source of findings. This agent
        # participates in the workflow without duplicating core heuristics.
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
