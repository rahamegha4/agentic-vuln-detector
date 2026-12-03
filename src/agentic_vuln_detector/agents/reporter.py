from .base import AgentContext, BaseAgent


class ReportingAgent(BaseAgent):
    name = "reporter"

    def run(self, context: AgentContext) -> AgentContext:
        context.workflow.append(self.name)
        context.agents.append(self.name)

        summary = {
            "total_findings": len(context.findings),
            "critical": sum(1 for f in context.findings if f.severity == "Critical"),
            "high": sum(1 for f in context.findings if f.severity == "High"),
            "medium": sum(1 for f in context.findings if f.severity == "Medium"),
            "low": sum(1 for f in context.findings if f.severity == "Low"),
        }

        context.report = {
            "contract_name": context.contract_name,
            "scan_summary": summary,
            "agents": list(context.agents),
            "workflow": list(context.workflow),
            "findings": [f.to_dict() for f in context.findings],
        }
        return context
