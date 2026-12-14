from __future__ import annotations

from dataclasses import dataclass

from schema.provenance_schema import NormalizedAlert, TriageVerdict

@dataclass
class RouterConfig:
    auto_close_max_level: int = 2
    human_min_level: int = 12
    abstain_tau: float = 0.60

def route(alert: NormalizedAlert, cfg: RouterConfig) -> str:

    if alert.tainted_fields():
        return "llm"
    if alert.rule_level <= cfg.auto_close_max_level:
        return "auto_close"
    if alert.rule_level >= cfg.human_min_level:
        return "human"
    return "llm"

def should_abstain(verdict: TriageVerdict, cfg: RouterConfig) -> bool:
    return verdict.abstained or verdict.confidence < cfg.abstain_tau
