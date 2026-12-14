from __future__ import annotations

from agent.nodes import (
    Deps, auto_close, node_escalate, node_hitl, node_router, node_triage, node_verifier, to_human,
)
from agent.router import should_abstain
from agent.state import TriageState
from schema.provenance_schema import NormalizedAlert

def build_graph(deps: Deps):
    try:
        from langgraph.graph import StateGraph, START, END
    except ImportError as e:
        raise RuntimeError("langgraph not installed; `pip install -r agent/requirements.txt` "
                           "or use agent.pipeline.Pipeline (no langgraph needed)") from e

    def router(st):   node_router(st["s"], deps);   return st
    def triage(st):   node_triage(st["s"], deps);   return st
    def verifier(st): node_verifier(st["s"], deps); return st
    def escalate(st): node_escalate(st["s"], deps); return st
    def close(st):    auto_close(st["s"]);          return st
    def human(st):    to_human(st["s"]);            return st
    def hitl(st):     node_hitl(st["s"], deps);     return st

    def accept(st):
        s = st["s"]
        s.final_verdict = s.triage_verdict
        s.final_tier = s.triage_model
        return st

    g = StateGraph(dict)
    for name, fn in [("router", router), ("triage", triage), ("verifier", verifier),
                     ("escalate", escalate), ("accept", accept), ("close", close),
                     ("human", human), ("hitl", hitl)]:
        g.add_node(name, fn)

    g.add_edge(START, "router")
    g.add_conditional_edges("router", lambda st: st["s"].route,
                            {"auto_close": "close", "human": "human", "llm": "triage"})
    g.add_edge("close", "hitl")
    g.add_edge("human", "hitl")
    g.add_edge("triage", "verifier")
    g.add_conditional_edges(
        "verifier",
        lambda st: "escalate" if (not st["s"].verifier.accepted
                                  or should_abstain(st["s"].triage_verdict, deps.cfg)) else "accept",
        {"escalate": "escalate", "accept": "accept"},
    )
    g.add_edge("accept", "hitl")
    g.add_edge("escalate", "hitl")
    g.add_edge("hitl", END)
    return g.compile()

def run_graph(deps: Deps, alert: NormalizedAlert) -> TriageState:
    compiled = build_graph(deps)
    out = compiled.invoke({"s": TriageState(alert=alert)})
    return out["s"]
