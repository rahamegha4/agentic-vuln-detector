from dataclasses import dataclass, field
from typing import List


@dataclass
class Finding:
    type: str
    severity: str
    score: float
    confidence: float
    function: str = ""
    line_start: int = 0
    line_end: int = 0
    evidence: List[str] = field(default_factory=list)
    exploit_path: List[str] = field(default_factory=list)
    reasoning: dict = field(default_factory=dict)

    def to_dict(self):
        return {
            "type": self.type,
            "severity": self.severity,
            "score": round(self.score, 2),
            "confidence": round(self.confidence, 2),
            "function": self.function,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "evidence": self.evidence,
            "exploit_path": self.exploit_path,
            "reasoning": self.reasoning,
        }
