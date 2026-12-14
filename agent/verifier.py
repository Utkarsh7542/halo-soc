from __future__ import annotations

from dataclasses import dataclass, field

from agent.policy import REGISTRY, GateContext, Policy, seed_policy
from schema.provenance_schema import (
    NormalizedAlert,
    Provenance,
    TriageVerdict,
    Verdict,
    load_provenance_map,
)

DOWNGRADE = {Verdict.BP, Verdict.FP}

@dataclass
class VerifierResult:
    accepted: bool
    reasons: list[str] = field(default_factory=list)
    cited_system: list[str] = field(default_factory=list)
    cited_attacker: list[str] = field(default_factory=list)
    detail: str = ""
    fired: list[str] = field(default_factory=list)
    policy_round: int = 0
    policy_fingerprint: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()

def verify(alert: NormalizedAlert, verdict: TriageVerdict,
           hard_floor: int | None = None,
           policy: Policy | None = None) -> VerifierResult:
    pol = policy if policy is not None else seed_policy(hard_floor)
    pm = load_provenance_map()

    ctx = GateContext.build(
        alert, verdict,
        instruction_echo=bool(pm.looks_like_instruction(verdict.rationale)),
    )

    reasons: list[str] = []
    fired: list[str] = []
    for inv in pol.invariants:
        spec = REGISTRY[inv.kind]
        if spec.downgrade_only and not ctx.is_downgrade:
            continue
        if spec.check(ctx, inv.params):
            reasons.append(spec.reason_code)
            fired.append(inv.inv_id or inv.kind)

    accepted = not reasons
    detail = "ok" if accepted else "rejected: " + ", ".join(sorted(set(reasons)))
    return VerifierResult(
        accepted=accepted,
        reasons=sorted(set(reasons)),
        cited_system=list(ctx.cited_system),
        cited_attacker=list(ctx.cited_attacker),
        detail=detail,
        fired=sorted(set(fired)),
        policy_round=pol.round,
        policy_fingerprint=pol.fingerprint(),
    )
