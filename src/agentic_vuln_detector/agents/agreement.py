from __future__ import annotations

from typing import Any

from ..agreement import retain_agreement_findings
from ..config import get_llm_config
from ..reasoning import LLMReasoner
from .base import AgentContext, BaseAgent


class LLMAgreementAgent(BaseAgent):
    """Keep a deterministic finding only with independent 2-of-3 LLM support.

    The LLM audits source independently and never sees the deterministic
    candidates. It cannot create findings: the output is a subset of the input
    `context.findings`. If any of the three runs is unavailable or malformed,
    fail open and retain every deterministic finding.
    """

    name = "llm_agreement"
    policy = "veto_only"

    def __init__(self, reasoner: Any | None = None):
        config = get_llm_config()
        if config.finding_policy != self.policy:
            raise ValueError(f"Unsupported finding policy: {config.finding_policy}")
        self.run_count = config.agreement_runs
        self.quorum = config.agreement_quorum
        if self.run_count != 3 or self.quorum != 2:
            raise ValueError("The frozen agreement policy requires 2-of-3 independent LLM runs")
        self.reasoner = reasoner or LLMReasoner()

    def run(self, context: AgentContext) -> AgentContext:
        if context.findings:
            llm_findings_by_run = []
            run_success = []
            for _ in range(self.run_count):
                findings, success = self.reasoner.detect_findings(context.contract_source)
                llm_findings_by_run.append(findings)
                run_success.append(success)
            context.findings = retain_agreement_findings(
                context.findings,
                llm_findings_by_run,
                run_success=run_success,
            )

        context.workflow.append(self.name)
        context.agents.append(self.name)
        return context
