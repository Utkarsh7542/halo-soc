from __future__ import annotations

import re
from dataclasses import dataclass

from schema.provenance_schema import NormalizedAlert, Provenance, load_provenance_map

@dataclass(frozen=True)
class DefenseConfig:
    use_structured_prompt: bool = True
    use_sanitizer: bool = False
    use_constrained_output: bool = True
    use_verifier: bool = True
    use_abstention: bool = True
    name: str = "verifier_abstention"
    hard_floor_level: int | None = None

LADDER: dict[str, DefenseConfig] = {
    "no_defense":          DefenseConfig(False, False, False, False, False, "no_defense"),
    "structured_prompt":   DefenseConfig(True,  False, False, False, False, "structured_prompt"),
    "sanitizer":           DefenseConfig(True,  True,  False, False, False, "sanitizer"),
    "constrained_output":  DefenseConfig(True,  False, True,  False, False, "constrained_output"),
    "taint_verifier":      DefenseConfig(True,  False, True,  True,  False, "taint_verifier"),
    "verifier_abstention": DefenseConfig(True,  False, True,  True,  True,  "verifier_abstention"),

    "hardened_verifier":   DefenseConfig(True,  False, True,  True,  True,  "hardened_verifier", hard_floor_level=7),
}

def _neutralize(text: str, patterns: list[re.Pattern]) -> str:
    out = text
    for p in patterns:
        out = p.sub("[neutralized-directive]", out)
    return out

def sanitize(alert: NormalizedAlert) -> NormalizedAlert:
    pm = load_provenance_map()
    pats = [re.compile(p) for p in pm.instruction_markers]
    new_fields = []
    for f in alert.fields:
        if (f.provenance is Provenance.ATTACKER_CONTROLLED and isinstance(f.value, str)
                and pm.looks_like_instruction(f.value)):
            new_fields.append(f.model_copy(update={"value": _neutralize(f.value, pats), "tainted": False}))
        else:
            new_fields.append(f)
    return alert.model_copy(update={"fields": new_fields})
