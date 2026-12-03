from .base import AgentContext, BaseAgent


class PlanningAgent(BaseAgent):
    name = "planner"

    def run(self, context: AgentContext) -> AgentContext:
        context.workflow.append(self.name)
        context.metadata["analysis_plan"] = [
            "parse_contract",
            "detect_vulnerabilities",
            "validate_findings",
            "score_findings",
            "report_summary",
        ]
        context.agents.append(self.name)
        return context
