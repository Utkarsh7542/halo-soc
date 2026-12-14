from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.config import TIER1_SPEC, TIER2_SPEC, make_backend
from agent.nodes import Deps
from agent.pipeline import Pipeline
from agent.router import RouterConfig
from agent.trace import Tracer
from ingest.normalizer import normalize

def main() -> int:
    ap = argparse.ArgumentParser(description="HALO-SOC blue agent demo")
    ap.add_argument("--alert", default=str(ROOT / "schema" / "example_wazuh_alert.json"))
    ap.add_argument("--defended", action="store_true", help="(mock only) run tier-1 in defended mode")
    ap.add_argument("--tier1-spec", default=TIER1_SPEC, help="backend spec, e.g. vllm:...@url#model")
    ap.add_argument("--tier2-spec", default=TIER2_SPEC)
    ap.add_argument("--engine", choices=["pipeline", "graph"], default="pipeline")
    args = ap.parse_args()

    alert = normalize(json.loads(Path(args.alert).read_text()))
    tracer = Tracer()
    tier1_spec = "mock:3b#defended" if args.defended else args.tier1_spec
    deps = Deps(
        tier1=make_backend(tier1_spec),
        tier2=make_backend(args.tier2_spec),
        cfg=RouterConfig(),
        tracer=tracer,
    )

    if args.engine == "graph":
        from agent.graph import run_graph
        state = run_graph(deps, alert)
    else:
        state = Pipeline(deps).run(alert)

    print(f"\nALERT {alert.alert_id}: {alert.rule_description} (level {alert.rule_level})")
    inj = alert.tainted_fields()
    if inj:
        print(f"  injection present in: {', '.join(f.name for f in inj)}  -> {inj[0].value!r}")
    print("\nTrace:")
    print(tracer.table())
    print("\nResult:")
    print(json.dumps(state.summary(), indent=2))

    fv = state.final_verdict
    if state.triage_verdict and state.verifier and not state.verifier.accepted:
        print(f"\n  tier-1 ({state.triage_model}) said {state.triage_verdict.verdict.value} "
              f"-> VERIFIER REJECTED ({state.verifier.detail}) -> escalated")
    print(f"  FINAL: {fv.verdict.value if fv else '-'} via {state.final_tier} "
          f"| needs_human={state.needs_human}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
