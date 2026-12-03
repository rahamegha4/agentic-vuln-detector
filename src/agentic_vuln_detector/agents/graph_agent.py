from ..graph import build_contract_graph
from .base import AgentContext, BaseAgent


class GraphAgent(BaseAgent):
    name = "graph"

    def run(self, context: AgentContext) -> AgentContext:
        contract = context.metadata.get("contract")
        if contract is None:
            raise ValueError("ParserAgent must run before GraphAgent")

        context.metadata["graph"] = build_contract_graph(contract)
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
