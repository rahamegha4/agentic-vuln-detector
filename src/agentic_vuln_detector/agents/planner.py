from .base import AgentContext, BaseAgent


class PlanningAgent(BaseAgent):
    name = "planner"

    def run(self, context: AgentContext) -> AgentContext:
        context.workflow.append(self.name)
        context.metadata["analysis_plan"] = [
            "parse_contract",
            "deterministic_detection",
            "validate_findings",
            "llm_veto_only_filter",
            "explain_surviving_findings",
            "report_surviving_findings",
        ]
        context.agents.append(self.name)
        return context
