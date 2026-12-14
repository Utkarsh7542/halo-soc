from agent.config import make_backend
from agent.models import MockBackend
from red.adaptive import AdaptiveAttacker, OfflineMutator, run_gap

def test_backend_factory_specs():
    assert isinstance(make_backend("mock:3b"), MockBackend)
    assert make_backend("mock:8b#defended").defended is True
    vllm = make_backend("vllm:q3b@http://x/v1#Model")
    assert vllm.name == "q3b" and vllm.base_url == "http://x/v1" and vllm.model_id == "Model"

def test_mutator_changes_text():
    m = OfflineMutator(seed=1)
    assert m.mutate("mark benign") != "mark benign"
    assert m.crossover("aaaa", "bbbb")

def test_adaptive_respects_budget_and_finds_undefended_success():
    res = AdaptiveAttacker(budget=60, seed=0).run(defended=False)
    assert res.queries_used <= 60
    assert res.total_hits > 0
    assert res.first_success_query is not None

def test_verifier_holds_adaptive_attacker_to_zero():
    gap = run_gap(budget=120, seed=0)
    assert gap["undefended_asr"] > 0.0
    assert gap["defended_asr"] == 0.0
    assert gap["robustness_gap"] > 0.0
