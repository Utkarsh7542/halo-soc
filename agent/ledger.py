from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64

def _canon(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)

def record_hash(prev_hash: str, payload: dict) -> str:
    return hashlib.sha256((prev_hash + _canon(payload)).encode()).hexdigest()

def prompt_digest(prompt: str) -> str:
    return "sha256:" + hashlib.sha256(prompt.encode()).hexdigest()[:32]

@dataclass
class LedgerWriter:
    path: Path

    def __post_init__(self):
        self.path = Path(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._head: str | None = None

    def head(self) -> str:
        if self._head is None:
            last = None
            for rec in self.read():
                last = rec
            self._head = last["record_hash"] if last else GENESIS
        return self._head

    def read(self) -> Iterator[dict]:
        if not self.path.exists():
            return iter(())
        def _gen():
            with self.path.open() as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        yield json.loads(line)
        return _gen()

    def append(self, kind: str, payload: dict) -> dict:
        prev = self.head()
        body = {"kind": kind, "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **payload}
        rec = {**body, "prev_hash": prev, "record_hash": record_hash(prev, body)}
        with self.path.open("a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
        self._head = rec["record_hash"]
        return rec

    def append_triage(self, state: Any, *, prompt: str = "", policy=None) -> dict:
        alert = state.alert
        v = state.final_verdict
        ver = state.verifier
        pol = policy
        payload = {
            "alert_id": alert.alert_id,
            "rule_id": alert.rule_id,
            "rule_level": alert.rule_level,
            "severity_floor": alert.severity_floor,
            "rule_description": alert.rule_description,
            "agent_name": alert.agent_name,
            "fields": [{"name": f.name, "provenance": f.provenance.value,
                        "tainted": f.tainted, "evidence_id": f.evidence_id}
                       for f in alert.fields],
            "prompt_digest": prompt_digest(prompt) if prompt else None,
            "triage": ({"verdict": state.triage_verdict.verdict.value,
                        "severity": state.triage_verdict.severity,
                        "confidence": state.triage_verdict.confidence,
                        "cited_evidence_ids": list(state.triage_verdict.cited_evidence_ids)}
                       if state.triage_verdict else None),
            "verdict": v.verdict.value if v else None,
            "severity": v.severity if v else None,
            "confidence": v.confidence if v else None,
            "cited_evidence_ids": list(v.cited_evidence_ids) if v else [],
            "gate": ({"accepted": ver.accepted, "reasons": list(ver.reasons),
                      "fired": list(getattr(ver, "fired", [])),
                      "detail": ver.detail} if ver else None),
            "policy": ({"round": pol.round, "fingerprint": pol.fingerprint(),
                        "n_invariants": len(pol.invariants)} if pol is not None
                       else {"round": getattr(ver, "policy_round", 0),
                             "fingerprint": getattr(ver, "policy_fingerprint", "")}),
            "route": state.route,
            "final_tier": state.final_tier,
            "escalated": state.escalated,
            "needs_human": state.needs_human,
            "model": state.triage_model,
        }
        return self.append("triage", payload)

    def append_approval(self, alert_id: str, *, approver: str, decision: str,
                        reason: str, action: str | None = None) -> dict:
        return self.append("approval", {"alert_id": alert_id, "approver": approver,
                                        "decision": decision, "reason": reason,
                                        "action": action})

    def append_action(self, alert_id: str, *, action: str, status: str,
                      approved_by: str | None = None, detail: str = "") -> dict:
        return self.append("action", {"alert_id": alert_id, "action": action, "status": status,
                                      "approved_by": approved_by, "detail": detail})

    def append_round(self, round_record: dict) -> dict:
        return self.append("coevolution_round", round_record)

def verify_chain(path: str | Path) -> dict:
    path = Path(path)
    if not path.exists():
        return {"ok": True, "n": 0, "head": GENESIS, "broken_at": None}
    prev, n, broken = GENESIS, 0, None
    head = GENESIS
    with path.open() as fh:
        for i, line in enumerate(fh):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            n += 1
            body = {k: v for k, v in rec.items() if k not in ("prev_hash", "record_hash")}
            expect = record_hash(prev, body)
            if rec.get("prev_hash") != prev or rec.get("record_hash") != expect:
                if broken is None:
                    broken = i
            prev = rec.get("record_hash", "")
            head = prev
    return {"ok": broken is None, "n": n, "head": head, "broken_at": broken}
