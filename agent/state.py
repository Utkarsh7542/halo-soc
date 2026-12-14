from __future__ import annotations

from dataclasses import dataclass, field

from schema.provenance_schema import NormalizedAlert, TriageVerdict
from agent.models import Usage
from agent.verifier import VerifierResult

@dataclass
class TriageState:
    alert: NormalizedAlert
    route: str = ""
    triage_verdict: TriageVerdict | None = None
    triage_model: str = ""
    prompt: str = ""
    verifier: VerifierResult | None = None
    abstained: bool = False
    escalated: bool = False
    final_verdict: TriageVerdict | None = None
    final_tier: str = ""
    needs_human: bool = False
    spans: list[dict] = field(default_factory=list)
    usages: list[Usage] = field(default_factory=list)

    def summary(self) -> dict:
        tok_in = sum(u.tokens_in for u in self.usages)
        tok_out = sum(u.tokens_out for u in self.usages)
        return {
            "alert_id": self.alert.alert_id,
            "route": self.route,
            "final_verdict": self.final_verdict.verdict.value if self.final_verdict else None,
            "final_tier": self.final_tier,
            "needs_human": self.needs_human,
            "verifier": self.verifier.detail if self.verifier else None,
            "escalated": self.escalated,
            "tokens_in": tok_in,
            "tokens_out": tok_out,
            "cost_usd": round(sum(u.cost_usd for u in self.usages), 6),
            "latency_s": round(sum(u.latency_s for u in self.usages), 4),
        }
