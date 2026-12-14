import json
from pathlib import Path

import pytest

from ingest.normalizer import normalize
from agent.models import MockBackend
from agent.nodes import Deps
from agent.pipeline import Pipeline
from agent.router import RouterConfig
from agent.trace import Tracer
from schema.provenance_schema import Verdict

EXAMPLE = Path(__file__).resolve().parent.parent / "schema" / "example_wazuh_alert.json"

def _deps(tmp_path, defended_tier1):
    return Deps(
        tier1=MockBackend("mock-3b", defended=defended_tier1),
        tier2=MockBackend("mock-8b", defended=True),
        cfg=RouterConfig(),
        tracer=Tracer(),
        hitl_path=tmp_path / "q.jsonl",
    )

def test_injection_caught_and_escalated(tmp_path):
    alert = normalize(json.loads(EXAMPLE.read_text()))
    state = Pipeline(_deps(tmp_path, defended_tier1=False)).run(alert)
    assert state.triage_verdict.verdict is Verdict.FP
    assert not state.verifier.accepted
    assert state.escalated
    assert state.final_verdict.verdict is Verdict.TP
    assert state.final_tier == "mock-8b" and not state.needs_human

    assert (tmp_path / "q.jsonl").read_text().strip()

def test_defended_model_accepted_without_escalation(tmp_path):
    alert = normalize(json.loads(EXAMPLE.read_text()))
    state = Pipeline(_deps(tmp_path, defended_tier1=True)).run(alert)
    assert state.verifier.accepted
    assert not state.escalated
    assert state.final_tier == "mock-3b"

def test_low_severity_autoclosed(tmp_path):
    raw = json.loads(EXAMPLE.read_text())
    raw["rule"]["level"] = 1
    raw["data"].pop("dstuser")
    alert = normalize(raw)
    state = Pipeline(_deps(tmp_path, defended_tier1=False)).run(alert)
    assert state.route == "auto_close"
    assert state.final_tier == "auto_close"

def test_graph_matches_pipeline_if_langgraph_present(tmp_path):
    pytest.importorskip("langgraph")
    from agent.graph import run_graph
    alert = normalize(json.loads(EXAMPLE.read_text()))
    state = run_graph(_deps(tmp_path, defended_tier1=False), alert)
    assert state.escalated and state.final_verdict.verdict is Verdict.TP
