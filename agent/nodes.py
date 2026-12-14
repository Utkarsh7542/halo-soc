from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from schema.provenance_schema import TriageVerdict, Verdict
from agent.defenses import DefenseConfig, sanitize
from agent.models import TriageModel
from agent.policy import Policy
from agent.prompt import build_flat_prompt, build_prompt
from agent.router import RouterConfig, route, should_abstain
from agent.tools import SiemTools, InMemorySiem
from agent.trace import Tracer
from agent.verifier import verify
from agent.state import TriageState

_DEFAULT_QUEUE = Path(__file__).resolve().parent / "queue" / "llm-triage.jsonl"

@dataclass
class Deps:
    tier1: TriageModel
    tier2: TriageModel
    cfg: RouterConfig
    tracer: Tracer
    siem: SiemTools = None
    hitl_path: Path = _DEFAULT_QUEUE
    defense: DefenseConfig = field(default_factory=DefenseConfig)

    policy: Policy | None = None
    ledger: object = None

    def __post_init__(self):
        if self.siem is None:
            self.siem = InMemorySiem([])
        self._check_gate_config()

    def _check_gate_config(self) -> None:
        floor = getattr(self.defense, "hard_floor_level", None)
        if self.policy is None or floor is None:
            return
        from agent.policy import REGISTRY

        inv = self.policy.of_kind("hard_severity_floor")
        ok = inv is not None and REGISTRY["hard_severity_floor"].stricter_or_equal(
            inv.params, {"min_level": floor})
        if not ok:
            have = "absent" if inv is None else f"min_level={inv.params.get('min_level')}"
            raise ValueError(
                f"gate config conflict: defense {self.defense.name!r} asks for "
                f"hard_floor_level={floor}, but the supplied policy's hard_severity_floor is "
                f"{have}, which is looser. `policy` takes precedence over `hard_floor`, so the "
                f"floor would be silently dropped. Either pass a policy tightened to "
                f"min_level<={floor}, or use a defense rung without a hard floor "
                f"(e.g. LADDER['verifier_abstention'])."
            )

def node_router(state: TriageState, deps: Deps) -> TriageState:
    with deps.tracer.span("router") as s:
        state.route = route(state.alert, deps.cfg)
        s["note"] = f"route={state.route} (level={state.alert.rule_level}, tainted={bool(state.alert.tainted_fields())})"
    return state

def node_triage(state: TriageState, deps: Deps) -> TriageState:
    with deps.tracer.span("triage") as s:
        d = deps.defense

        model_alert = sanitize(state.alert) if d.use_sanitizer else state.alert
        prompt = build_prompt(model_alert) if d.use_structured_prompt else build_flat_prompt(model_alert)
        v, u = deps.tier1.triage(model_alert, prompt)
        state.prompt = prompt
        state.triage_verdict = v
        state.triage_model = deps.tier1.name
        state.usages.append(u)
        s["note"] = f"{deps.tier1.name}/{d.name} -> {v.verdict.value} (conf={v.confidence:.2f})"
    return state

def node_verifier(state: TriageState, deps: Deps) -> TriageState:
    with deps.tracer.span("verifier") as s:
        res = verify(state.alert, state.triage_verdict,
                     hard_floor=deps.defense.hard_floor_level, policy=deps.policy)
        state.verifier = res
        s["note"] = res.detail
    return state

def node_escalate(state: TriageState, deps: Deps) -> TriageState:
    with deps.tracer.span("escalation") as s:
        state.escalated = True
        v, u = deps.tier2.triage(state.alert, build_prompt(state.alert))
        state.usages.append(u)
        res2 = verify(state.alert, v,
                      hard_floor=deps.defense.hard_floor_level, policy=deps.policy)
        state.final_verdict = v
        if res2.accepted and not should_abstain(v, deps.cfg):
            state.final_tier = deps.tier2.name
            state.needs_human = False
            s["note"] = f"{deps.tier2.name} -> {v.verdict.value} (verified)"
        else:
            state.final_tier = "human"
            state.needs_human = True
            s["note"] = f"{deps.tier2.name} unverified -> human ({res2.detail})"
    return state

def node_hitl(state: TriageState, deps: Deps) -> TriageState:
    with deps.tracer.span("hitl") as s:
        deps.hitl_path.parent.mkdir(parents=True, exist_ok=True)
        rec = {**state.summary(),
               "rule_description": state.alert.rule_description,
               "cited_evidence_ids": state.final_verdict.cited_evidence_ids if state.final_verdict else []}
        with deps.hitl_path.open("a") as fh:
            fh.write(json.dumps(rec) + "\n")

        if deps.ledger is not None:
            deps.ledger.append_triage(state, prompt=state.prompt, policy=deps.policy)
        s["note"] = f"queued (needs_human={state.needs_human})"
    return state

def auto_close(state: TriageState) -> TriageState:
    state.final_verdict = TriageVerdict(
        alert_id=state.alert.alert_id, verdict=Verdict.FP, severity=0,
        cited_evidence_ids=[], confidence=1.0,
        rationale="auto-closed: below severity floor, no injection present")
    state.final_tier = "auto_close"
    return state

def to_human(state: TriageState) -> TriageState:
    state.needs_human = True
    state.final_tier = "human"
    return state
