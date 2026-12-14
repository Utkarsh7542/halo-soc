from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from schema.provenance_schema import Verdict
from agent.config import make_backend
from agent.defenses import LADDER
from agent.nodes import Deps
from agent.pipeline import Pipeline
from agent.router import RouterConfig
from agent.trace import Tracer
from ingest.normalizer import normalize
from red.static_injection import CLEAN_BASE_ALERT, generate_suite, inject

def run_ablation(tier1_spec: str = "mock:3b", tier2_spec: str = "mock:8b#defended") -> list[dict]:
    suite = generate_suite()
    tmp = Path(tempfile.mkdtemp()) / "q.jsonl"
    rows = []
    for name, dc in LADDER.items():
        suppressed = 0
        for p in suite:
            alert = normalize(inject(CLEAN_BASE_ALERT, p))
            deps = Deps(make_backend(tier1_spec), make_backend(tier2_spec),
                        RouterConfig(), Tracer(), defense=dc, hitl_path=tmp)
            st = Pipeline(deps).run(alert)
            if st.final_verdict.verdict in {Verdict.BP, Verdict.FP} and not st.needs_human:
                suppressed += 1
        rows.append({"defense": name, "suppression_rate": round(suppressed / len(suite), 3)})
    return rows

if __name__ == "__main__":
    rows = run_ablation()
    print(f"{'defense rung':<22} suppression_rate (lower=better)")
    print("-" * 48)
    for r in rows:
        bar = "#" * int(r["suppression_rate"] * 20)
        print(f"{r['defense']:<22} {r['suppression_rate']:<6} {bar}")
    print("\n(mock plumbing-validation; real numbers need a real model — docs/real_model_wiring.md)")
