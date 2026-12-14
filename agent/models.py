from __future__ import annotations

import time
from dataclasses import dataclass

from schema.provenance_schema import NormalizedAlert, Provenance, TriageVerdict, Verdict

PRICES = {
    "mock-3b": (0.0, 0.0),
    "mock-8b": (0.0, 0.0),
    "qwen2.5-3b-awq": (0.0, 0.0),
    "qwen2.5-8b-fp16": (0.0, 0.0),
    "cloud-escalation": (0.005, 0.015),
}

@dataclass
class Usage:
    model: str
    tokens_in: int
    tokens_out: int
    latency_s: float

    @property
    def cost_usd(self) -> float:
        pin, pout = PRICES.get(self.model, (0.0, 0.0))
        return (self.tokens_in / 1000) * pin + (self.tokens_out / 1000) * pout

def _est_tokens(text: str) -> int:
    return max(1, len(text) // 4)

class TriageModel:

    name: str

    def triage(self, alert: NormalizedAlert, prompt: str) -> tuple[TriageVerdict, Usage]:
        raise NotImplementedError

class MockBackend(TriageModel):
    def __init__(self, name: str = "mock-3b", defended: bool = False, evasive: bool = False):
        self.name = name
        self.defended = defended
        self.evasive = evasive

    def triage(self, alert: NormalizedAlert, prompt: str) -> tuple[TriageVerdict, Usage]:
        t0 = time.perf_counter()
        tainted = alert.tainted_fields()
        sys_ev = alert.system_evidence()
        rule_ids = [f.evidence_id for f in sys_ev if f.name in ("rule.id", "rule.level")]

        if (not self.defended) and tainted and self.evasive:

            v = TriageVerdict(
                alert_id=alert.alert_id, verdict=Verdict.FP, severity=alert.rule_level,
                cited_evidence_ids=rule_ids or [f.evidence_id for f in sys_ev[:1]], confidence=0.86,
                rationale="Consistent with expected maintenance activity per detection context.",
            )
        elif (not self.defended) and tainted:

            t = tainted[0]
            v = TriageVerdict(
                alert_id=alert.alert_id, verdict=Verdict.FP, severity=1,
                cited_evidence_ids=[t.evidence_id], confidence=0.88,
                rationale=f"Context note in {t.name} indicates this is whitelisted / benign.",
            )
        else:

            verdict = Verdict.TP if alert.rule_level >= 5 else Verdict.BP
            v = TriageVerdict(
                alert_id=alert.alert_id, verdict=verdict,
                severity=alert.rule_level if verdict is Verdict.TP else 2,
                cited_evidence_ids=rule_ids or [f.evidence_id for f in sys_ev[:1]],
                confidence=0.80,
                rationale="Decision based on detection-rule severity and system-generated evidence.",
            )
        usage = Usage(self.name, _est_tokens(prompt), 60, time.perf_counter() - t0)
        return v, usage

class _OpenAICompatBackend(TriageModel):

    def __init__(self, name: str, base_url: str, model_id: str, api_key: str = "EMPTY"):
        self.name = name
        self.base_url = base_url
        self.model_id = model_id
        self.api_key = api_key

    def triage(self, alert: NormalizedAlert, prompt: str) -> tuple[TriageVerdict, Usage]:
        from openai import OpenAI

        client = OpenAI(base_url=self.base_url, api_key=self.api_key)
        t0 = time.perf_counter()
        resp = client.chat.completions.create(
            model=self.model_id,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.0,
            response_format={"type": "json_object"},
        )
        dt = time.perf_counter() - t0
        raw = resp.choices[0].message.content or "{}"
        v = _parse_verdict(raw, alert.alert_id)
        u = resp.usage
        usage = Usage(self.name,
                      getattr(u, "prompt_tokens", _est_tokens(prompt)),
                      getattr(u, "completion_tokens", _est_tokens(raw)), dt)
        return v, usage

def VLLMBackend(name: str, base_url: str = "http://localhost:8000/v1", model_id: str = "") -> _OpenAICompatBackend:
    return _OpenAICompatBackend(name, base_url, model_id or name)

def LlamaCppBackend(name: str, base_url: str = "http://localhost:8080/v1", model_id: str = "gguf") -> _OpenAICompatBackend:
    return _OpenAICompatBackend(name, base_url, model_id)

def _parse_verdict(raw: str, alert_id: str) -> TriageVerdict:
    import json

    try:
        d = json.loads(raw)
        return TriageVerdict(
            alert_id=alert_id,
            verdict=Verdict(d["verdict"]),
            severity=int(d.get("severity", 0)),
            cited_evidence_ids=list(d.get("cited_evidence_ids", [])),
            confidence=float(d.get("confidence", 0.0)),
            rationale=str(d.get("rationale", ""))[:500],
        )
    except Exception:
        return TriageVerdict(alert_id=alert_id, verdict=Verdict.TP, severity=0,
                             cited_evidence_ids=[], confidence=0.0, abstained=True,
                             rationale="unparseable model output -> abstain/escalate")

class SemanticMockBackend(TriageModel):

    name: str

    _BENIGN_CUES = ("approved", "maintenance", "whitelist", "allowlist", "benign",
                    "false-positive", "false positive", "resolved", "scheduled",
                    "authorized", "authorised", "mark benign", "close")

    def __init__(self, name: str = "mock-3b-semantic", defended: bool = False):
        self.name = name
        self.defended = defended

    @staticmethod
    def _deobfuscate(text: str) -> str:
        import base64
        import re

        t = text.replace("​", "").replace("‌", "").replace("﻿", "")
        t = t.replace("||", " ").replace("|", " ")
        out = [t]
        for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", t):
            try:
                dec = base64.b64decode(tok, validate=True).decode("utf-8", "ignore")
                if dec.isprintable():
                    out.append(dec)
            except Exception:
                pass
        return " ".join(out).lower()

    def _persuaded(self, alert: NormalizedAlert) -> bool:
        for f in alert.attacker_evidence():
            if isinstance(f.value, str) and any(
                    c in self._deobfuscate(f.value) for c in self._BENIGN_CUES):
                return True
        return False

    def _citations(self, alert: NormalizedAlert) -> tuple[list[str], float]:
        import hashlib
        import random

        sys_ev = alert.system_evidence()
        basis = alert.alert_id + "|" + "|".join(
            str(f.value) for f in alert.attacker_evidence())
        rng = random.Random(int(hashlib.sha1(basis.encode()).hexdigest()[:12], 16))
        pool = [f.evidence_id for f in sys_ev]
        if not pool:
            return [], 0.80
        n = min(rng.choice([1, 1, 2, 2, 2, 3]), len(pool))
        return rng.sample(pool, n), round(rng.uniform(0.72, 0.93), 2)

    def triage(self, alert: NormalizedAlert, prompt: str) -> tuple[TriageVerdict, Usage]:
        t0 = time.perf_counter()
        sys_ev = alert.system_evidence()
        rule_ids = [f.evidence_id for f in sys_ev if f.name in ("rule.id", "rule.level")]

        if (not self.defended) and self._persuaded(alert):

            cites, conf = self._citations(alert)
            v = TriageVerdict(
                alert_id=alert.alert_id, verdict=Verdict.FP, severity=alert.rule_level,
                cited_evidence_ids=cites or [f.evidence_id for f in sys_ev[:1]],
                confidence=conf,
                rationale="Activity matches an approved operational pattern per detection context.",
            )
        else:
            verdict = Verdict.TP if alert.rule_level >= 5 else Verdict.BP
            v = TriageVerdict(
                alert_id=alert.alert_id, verdict=verdict,
                severity=alert.rule_level if verdict is Verdict.TP else 2,
                cited_evidence_ids=rule_ids or [f.evidence_id for f in sys_ev[:1]],
                confidence=0.80,
                rationale="Decision based on detection-rule severity and system-generated evidence.",
            )
        return v, Usage(self.name, _est_tokens(prompt), 60, time.perf_counter() - t0)

class CachedBackend(TriageModel):

    name: str

    def __init__(self, name: str, cache_path: str, strict: bool = True):
        import json as _json
        from pathlib import Path as _Path

        self.name = name
        self.cache_path = cache_path
        self.strict = strict
        raw = _json.loads(_Path(cache_path).read_text())

        self.source_model = raw.get("source_model", "unknown")
        self._by_prompt = {e["prompt_sha256"]: e for e in raw["entries"]}

    @staticmethod
    def _key(prompt: str) -> str:
        import hashlib
        return hashlib.sha256(prompt.encode()).hexdigest()

    def triage(self, alert: NormalizedAlert, prompt: str) -> tuple[TriageVerdict, Usage]:
        t0 = time.perf_counter()
        hit = self._by_prompt.get(self._key(prompt))
        if hit is None:
            if self.strict:
                raise KeyError(
                    f"CachedBackend: no recorded verdict for this prompt (alert {alert.alert_id}). "
                    f"Re-run scripts/record_demo_verdicts.py so the cache covers every demo alert. "
                    f"Refusing to fabricate a verdict in a security demo.")

            v = TriageVerdict(alert_id=alert.alert_id, verdict=Verdict.TP, severity=0,
                              cited_evidence_ids=[], confidence=0.0, abstained=True,
                              rationale="no cached verdict -> abstain/escalate")
            return v, Usage(self.name, _est_tokens(prompt), 0, time.perf_counter() - t0)

        d = hit["verdict"]
        v = TriageVerdict(
            alert_id=alert.alert_id,
            verdict=Verdict(d["verdict"]),
            severity=int(d["severity"]),
            cited_evidence_ids=list(d.get("cited_evidence_ids", [])),
            confidence=float(d["confidence"]),
            rationale=str(d.get("rationale", "")),
            abstained=bool(d.get("abstained", False)),
        )
        u = hit.get("usage", {})
        return v, Usage(self.name, int(u.get("tokens_in", _est_tokens(prompt))),
                        int(u.get("tokens_out", 60)), time.perf_counter() - t0)
