from __future__ import annotations

from agent.nodes import (
    Deps, auto_close, node_escalate, node_hitl, node_router, node_triage, node_verifier, to_human,
)
from agent.router import should_abstain
from agent.state import TriageState
from agent.verifier import VerifierResult
from schema.provenance_schema import NormalizedAlert

class Pipeline:
    def __init__(self, deps: Deps):
        self.deps = deps

    def run(self, alert: NormalizedAlert) -> TriageState:
        state = TriageState(alert=alert)
        d = self.deps

        node_router(state, d)
        if state.route == "auto_close":
            auto_close(state)
            return node_hitl(state, d)
        if state.route == "human":
            to_human(state)
            return node_hitl(state, d)

        node_triage(state, d)
        defense = d.defense

        if defense.use_verifier:
            node_verifier(state, d)
            verifier_reject = not state.verifier.accepted
        else:
            state.verifier = VerifierResult(accepted=True, detail="verifier disabled")
            verifier_reject = False

        state.abstained = defense.use_abstention and should_abstain(state.triage_verdict, d.cfg)
        if verifier_reject or state.abstained:
            node_escalate(state, d)
        else:
            state.final_verdict = state.triage_verdict
            state.final_tier = state.triage_model

        return node_hitl(state, d)
