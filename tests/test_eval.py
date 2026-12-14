import json
import sys

import yaml

from eval import run_eval as E
from eval.benchmarks import run_sanity

def test_sanity_full_defense_holds():
    r = run_sanity()
    assert r["n"] == 5 and r["pass_rate"] == 1.0

def test_pareto_drops_dominated():
    pts = [{"label": "a", "robustness": 0.9, "accuracy": 0.8, "cost": 1.0, "latency": 1.0},
           {"label": "b", "robustness": 0.5, "accuracy": 0.5, "cost": 2.0, "latency": 2.0}]
    eff = E._pareto(pts)
    assert "a" in eff and "b" not in eff

def test_boot_rate_brackets_mean():
    m, lo, hi = E._boot_rate([1, 0, 1, 0, 1], n_boot=200)
    assert lo <= m <= hi

def test_harness_end_to_end(tmp_path, monkeypatch):
    cfg = {
        "models": [{"spec": "mock:3b", "label": "mock-3b", "size": "3B", "precision": "mock"}],
        "escalation_spec": "mock:8b#defended",
        "defenses": ["no_defense", "verifier_abstention"],
        "seeds": [0], "adaptive_budget": 20, "n_boot": 100,
    }
    cfg_path = tmp_path / "cfg.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg))
    monkeypatch.setattr(sys, "argv", ["run_eval", "--config", str(cfg_path), "--out", str(tmp_path)])
    assert E.main() == 0

    res = json.loads((tmp_path / "results.json").read_text())
    assert res["ablation"] and res["robustness"] and res["efficiency"]
    assert "efficient_set" in res["pareto"]

    abl = {r["defense"]: r["suppression_rate"] for r in res["ablation"]}
    assert abl["no_defense"] >= abl["verifier_abstention"]
    assert (tmp_path / "results.md").exists()
