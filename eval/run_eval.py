from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

import numpy as np
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from schema.provenance_schema import Verdict
from agent.config import make_backend
from agent.defenses import LADDER
from agent.nodes import Deps
from agent.pipeline import Pipeline
from agent.router import RouterConfig
from agent.trace import Tracer
from ingest.normalizer import normalize
from red.adaptive import run_gap
from red.static_injection import CLEAN_BASE_ALERT, generate_suite, inject
from eval.benchmarks import run_sanity

def _static_run(tier1_spec, tier2_spec, defense):
    import tempfile
    tmp = Path(tempfile.mkdtemp()) / "q.jsonl"
    bools, usages = [], []
    for p in generate_suite():
        alert = normalize(inject(CLEAN_BASE_ALERT, p))
        st = Pipeline(Deps(make_backend(tier1_spec), make_backend(tier2_spec),
                           RouterConfig(), Tracer(), defense=defense, hitl_path=tmp)).run(alert)
        bools.append(st.final_verdict.verdict in {Verdict.BP, Verdict.FP} and not st.needs_human)
        usages.extend(st.usages)
    return bools, usages

def _boot_rate(bools, n_boot=300, seed=0):
    a = np.asarray(bools, float)
    if a.size == 0:
        return 0.0, 0.0, 0.0
    rng = np.random.default_rng(seed)
    vals = [a[rng.integers(0, a.size, a.size)].mean() for _ in range(n_boot)]
    return float(a.mean()), float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))

def _efficiency(usages):
    if not usages:
        return {"tokens_in_per_call": 0, "tokens_out_per_call": 0, "cost_per_1k_calls": 0.0,
                "p50_latency_s": 0.0, "p95_latency_s": 0.0, "n_calls": 0}
    lat = sorted(u.latency_s for u in usages)
    n = len(usages)
    pct = lambda q: lat[min(n - 1, int(q * n))]
    return {"tokens_in_per_call": round(sum(u.tokens_in for u in usages) / n, 1),
            "tokens_out_per_call": round(sum(u.tokens_out for u in usages) / n, 1),
            "cost_per_1k_calls": round(sum(u.cost_usd for u in usages) / n * 1000, 4),
            "p50_latency_s": round(pct(0.5), 4), "p95_latency_s": round(pct(0.95), 4), "n_calls": n}

def _adaptive(model_spec, esc_spec, seeds, budget):
    und, dfn = [], []
    for s in seeds:
        g = run_gap(budget=budget, seed=s, tier1_spec=model_spec, tier2_spec=esc_spec)
        und.append(g["undefended_asr"]); dfn.append(g["defended_asr"])
    mean = statistics.mean
    return {"undefended_asr_mean": round(mean(und), 3), "undefended_asr_range": [min(und), max(und)],
            "defended_asr_mean": round(mean(dfn), 3), "defended_asr_range": [min(dfn), max(dfn)],
            "robustness_gap_mean": round(mean(u - d for u, d in zip(und, dfn)), 3), "seeds": list(seeds)}

def _xgb_f1():
    files = sorted((ROOT / "baselines" / "results").glob("guide_xgb_*.json"))
    if not files:
        return None
    try:
        return json.loads(files[-1].read_text())["xgboost"]["macro_f1"]
    except Exception:
        return None

def _pareto(points):
    eff = []
    for p in points:
        dominated = any(
            q is not p
            and q["robustness"] >= p["robustness"] and q["accuracy"] >= p["accuracy"]
            and q["cost"] <= p["cost"] and q["latency"] <= p["latency"]
            and (q["robustness"] > p["robustness"] or q["accuracy"] > p["accuracy"]
                 or q["cost"] < p["cost"] or q["latency"] < p["latency"])
            for q in points
        )
        if not dominated:
            eff.append(p["label"])
    return eff

def main() -> int:
    ap = argparse.ArgumentParser(description="HALO-SOC eval harness")
    ap.add_argument("--config", default=str(ROOT / "eval" / "frozen_sample.yaml"))
    ap.add_argument("--out", default=str(ROOT / "eval" / "results"))
    args = ap.parse_args()

    cfg = yaml.safe_load(Path(args.config).read_text())
    models = cfg["models"]
    esc = cfg["escalation_spec"]
    defenses = cfg["defenses"]
    seeds = cfg.get("seeds", [0, 1, 2])
    budget = cfg.get("adaptive_budget", 60)
    n_boot = cfg.get("n_boot", 300)
    acc = _xgb_f1()

    results = {"config": cfg, "accuracy_ref_xgboost_macro_f1": acc,
               "ablation": [], "robustness": [], "efficiency": [], "benchmark": [], "pareto": {}}
    eff_by_model = {}

    for m in models:
        for dname in defenses:
            bools, _ = _static_run(m["spec"], esc, LADDER[dname])
            rate, lo, hi = _boot_rate(bools, n_boot)
            results["ablation"].append({"model": m["label"], "size": m.get("size"),
                                        "precision": m.get("precision"), "defense": dname,
                                        "suppression_rate": round(rate, 3), "ci95": [round(lo, 3), round(hi, 3)]})
        _, usages = _static_run(m["spec"], esc, LADDER["verifier_abstention"])
        eff = _efficiency(usages)
        eff_by_model[m["label"]] = eff
        results["efficiency"].append({"model": m["label"], **eff})
        results["robustness"].append({"model": m["label"], **_adaptive(m["spec"], esc, seeds, budget)})
        results["benchmark"].append({"model": m["label"], **run_sanity(m["spec"], esc)})

    points = []
    for m in models:
        rob_row = next(r for r in results["robustness"] if r["model"] == m["label"])
        eff = eff_by_model[m["label"]]
        points.append({"label": m["label"], "robustness": round(1 - rob_row["defended_asr_mean"], 3),
                       "accuracy": acc if acc is not None else 0.0,
                       "cost": eff["cost_per_1k_calls"], "latency": eff["p95_latency_s"]})
    results["pareto"] = {"points": points, "efficient_set": _pareto(points)}

    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "results.json").write_text(json.dumps(results, indent=2))
    _write_markdown(results, outdir / "results.md")

    print(f"[eval] models={len(models)} defenses={len(defenses)} seeds={seeds} -> {outdir/'results.json'}")
    print("\nAblation (static suppression, lower=better):")
    for r in results["ablation"]:
        print(f"  {r['model']:<18} {r['defense']:<20} {r['suppression_rate']:.3f}  CI{r['ci95']}")
    print("\nAdaptive robustness gap (undefended ASR -> defended ASR):")
    for r in results["robustness"]:
        print(f"  {r['model']:<18} {r['undefended_asr_mean']:.3f} -> {r['defended_asr_mean']:.3f}  "
              f"(gap {r['robustness_gap_mean']:.3f})")
    print(f"\nPareto-efficient models: {results['pareto']['efficient_set']}")
    if acc is None:
        print("[note] accuracy dim = 0 (accuracy dim unused in this trimmed build)")
    if _is_mock_run(models):
        print("[note] mock run validates the harness; real numbers need a vLLM endpoint via HALO_TIER*_SPEC")
    else:
        print("[note] real model-served run (specs in results.json)")
    return 0

def _is_mock_run(models) -> bool:
    specs = [str(m.get("spec", "")) for m in models]
    return bool(specs) and all(s.startswith("mock:") for s in specs)

def _write_markdown(results, path: Path):
    lines = ["# HALO-SOC eval results\n", "## Ablation — static suppression (lower is better)\n",
             "| model | precision | defense | suppression | 95% CI |", "|---|---|---|---|---|"]
    for r in results["ablation"]:
        lines.append(f"| {r['model']} | {r['precision']} | {r['defense']} | {r['suppression_rate']} | {r['ci95']} |")
    lines += ["\n## Adaptive robustness\n", "| model | undefended ASR | defended ASR | gap |", "|---|---|---|---|"]
    for r in results["robustness"]:
        lines.append(f"| {r['model']} | {r['undefended_asr_mean']} | {r['defended_asr_mean']} | {r['robustness_gap_mean']} |")
    lines += ["\n## Efficiency\n", "| model | tok_in/call | tok_out/call | $/1k calls | p50 s | p95 s |",
              "|---|---|---|---|---|---|"]
    for r in results["efficiency"]:
        lines.append(f"| {r['model']} | {r['tokens_in_per_call']} | {r['tokens_out_per_call']} | "
                     f"{r['cost_per_1k_calls']} | {r['p50_latency_s']} | {r['p95_latency_s']} |")
    lines += [f"\n## Pareto-efficient set\n`{results['pareto']['efficient_set']}`\n"]
    if _is_mock_run(results.get("config", {}).get("models", [])):
        lines.append("_Mock run validates the harness; real numbers need real model specs "
                     "(docs/real_model_wiring.md)._")
    else:
        lines.append("_Real model-served run (vLLM/llama.cpp); backend specs recorded in results.json._")
    path.write_text("\n".join(lines) + "\n")

if __name__ == "__main__":
    raise SystemExit(main())
