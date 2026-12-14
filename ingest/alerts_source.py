from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ingest.normalizer import normalize
from schema.provenance_schema import Provenance

def load_wazuh_alerts(path: str | Path) -> list[dict]:
    text = Path(path).read_text().strip()
    if not text:
        return []
    try:
        doc = json.loads(text)
        return doc if isinstance(doc, list) else [doc]
    except json.JSONDecodeError:
        out = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out

def has_attacker_channel(alert: dict) -> bool:
    na = normalize(alert)
    return any(f.provenance is Provenance.ATTACKER_CONTROLLED for f in na.fields)

def select_injection_bases(alerts: list[dict], min_level: int = 5) -> list[dict]:
    bases = []
    for a in alerts:
        na = normalize(a)
        if na.rule_level < min_level:
            continue
        if na.tainted_fields():
            continue
        if not any(f.provenance is Provenance.ATTACKER_CONTROLLED for f in na.fields):
            continue
        bases.append(a)
    return bases

def main() -> int:
    ap = argparse.ArgumentParser(description="Select injection bases from real Wazuh alerts")
    ap.add_argument("--path", default="data/samples/wazuh_alerts_sample.jsonl")
    ap.add_argument("--min-level", type=int, default=5)
    args = ap.parse_args()
    p = Path(args.path)
    if not p.exists():
        print(f"[alerts-source] {p} not found. Export your Wazuh manager alerts.json "
              "(after `make lab` + replay) and pass --path.", file=sys.stderr)
        return 2
    alerts = load_wazuh_alerts(p)
    bases = select_injection_bases(alerts, args.min_level)
    print(f"[alerts-source] {len(alerts)} alerts -> {len(bases)} injectable true-positive bases")
    for b in bases:
        na = normalize(b)
        chans = [f.name for f in na.fields if f.provenance is Provenance.ATTACKER_CONTROLLED]
        print(f"  level {na.rule_level:<2} {na.rule_description[:50]!r}  channels={chans}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
