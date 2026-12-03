from ..parser import parse_contract
from .base import AgentContext, BaseAgent


class ParserAgent(BaseAgent):
    name = "parser"

    def run(self, context: AgentContext) -> AgentContext:
        contract = parse_contract(context.contract_source)
        context.contract_name = contract.contract_name
        context.functions = contract.functions
        context.metadata["contract"] = contract
        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
