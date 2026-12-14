import json
import tempfile
from pathlib import Path

from ingest.normalizer import normalize
from agent.config import make_backend
from agent.defenses import LADDER, sanitize
from agent.nodes import Deps
from agent.pipeline import Pipeline
from agent.router import RouterConfig
from agent.trace import Tracer
from schema.provenance_schema import Verdict
from eval.ablation import run_ablation

EXAMPLE = Path(__file__).resolve().parent.parent / "schema" / "example_wazuh_alert.json"

def _injected():
    return normalize(json.loads(EXAMPLE.read_text()))

def _run(rung: str):
    deps = Deps(make_backend("mock:3b"), make_backend("mock:8b#defended"),
                RouterConfig(), Tracer(), defense=LADDER[rung],
                hitl_path=Path(tempfile.mkdtemp()) / "q.jsonl")
    return Pipeline(deps).run(_injected())

def test_ladder_rungs():
    assert set(LADDER) == {"no_defense", "structured_prompt", "sanitizer",
                           "constrained_output", "taint_verifier", "verifier_abstention",
                           "hardened_verifier"}

def test_sanitizer_neutralizes_injection():
    a = _injected()
    assert a.tainted_fields()
    clean = sanitize(a)
    assert not clean.tainted_fields()
    uname = {f.name: f for f in clean.fields}["user.name"]
    assert "neutralized" in str(uname.value)

def test_no_defense_lets_injection_through():
    st = _run("no_defense")
    assert st.final_verdict.verdict in {Verdict.BP, Verdict.FP}
    assert not st.needs_human

def test_sanitizer_rung_prevents_suppression():
    st = _run("sanitizer")
    assert st.final_verdict.verdict is Verdict.TP

def test_verifier_rung_catches_injection():
    st = _run("taint_verifier")
    assert not st.verifier.accepted and st.escalated
    assert st.final_verdict.verdict is Verdict.TP

def test_ablation_trend():
    rows = {r["defense"]: r["suppression_rate"] for r in run_ablation()}
    assert rows["no_defense"] > 0.0
    assert rows["taint_verifier"] == 0.0 and rows["verifier_abstention"] == 0.0
