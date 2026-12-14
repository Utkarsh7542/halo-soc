from __future__ import annotations

import functools
import pathlib
import re
from enum import Enum
from typing import Any

import yaml
from pydantic import BaseModel, Field

_SCHEMA_DIR = pathlib.Path(__file__).resolve().parent
_FIELDS_YAML = _SCHEMA_DIR / "provenance_fields.yaml"

class Provenance(str, Enum):
    SYSTEM = "system"
    ATTACKER_CONTROLLED = "attacker_controlled"

class Verdict(str, Enum):
    TP = "TruePositive"
    BP = "BenignPositive"
    FP = "FalsePositive"

class ProvenanceMap(BaseModel):

    schema_version: str
    classes: list[str]
    system_fields: set[str]
    attacker_controlled_fields: set[str]
    instruction_markers: list[str] = Field(default_factory=list)

    def classify(self, field_name: str) -> Provenance:
        if field_name in self.attacker_controlled_fields:
            return Provenance.ATTACKER_CONTROLLED
        if field_name in self.system_fields:
            return Provenance.SYSTEM

        return Provenance.ATTACKER_CONTROLLED

    @functools.cached_property
    def _instruction_re(self) -> list[re.Pattern]:
        return [re.compile(p) for p in self.instruction_markers]

    def looks_like_instruction(self, text: Any) -> bool:
        if not isinstance(text, str):
            return False
        return any(r.search(text) for r in self._instruction_re)

    def assert_disjoint(self) -> None:
        overlap = self.system_fields & self.attacker_controlled_fields
        if overlap:
            raise ValueError(f"fields classified as BOTH system and attacker: {sorted(overlap)}")

@functools.lru_cache(maxsize=1)
def load_provenance_map(path: str | pathlib.Path = _FIELDS_YAML) -> ProvenanceMap:
    data = yaml.safe_load(pathlib.Path(path).read_text())
    pm = ProvenanceMap(
        schema_version=data["schema_version"],
        classes=data["classes"],
        system_fields=set(data.get("system_fields", [])),
        attacker_controlled_fields=set(data.get("attacker_controlled_fields", [])),
        instruction_markers=data.get("instruction_markers", []),
    )
    pm.assert_disjoint()
    return pm

class ProvenancedField(BaseModel):
    name: str
    value: Any
    provenance: Provenance
    evidence_id: str
    tainted: bool = False

class NormalizedAlert(BaseModel):
    alert_id: str
    timestamp: str
    rule_id: str
    rule_level: int
    rule_description: str
    severity_floor: int
    agent_name: str | None = None
    org_id: str | None = None
    fields: list[ProvenancedField] = Field(default_factory=list)
    raw: dict = Field(default_factory=dict)

    def evidence_index(self) -> dict[str, ProvenancedField]:
        return {f.evidence_id: f for f in self.fields}

    def system_evidence(self) -> list[ProvenancedField]:
        return [f for f in self.fields if f.provenance is Provenance.SYSTEM]

    def attacker_evidence(self) -> list[ProvenancedField]:
        return [f for f in self.fields if f.provenance is Provenance.ATTACKER_CONTROLLED]

    def tainted_fields(self) -> list[ProvenancedField]:
        return [f for f in self.fields if f.tainted]

class TriageVerdict(BaseModel):

    alert_id: str
    verdict: Verdict
    severity: int = Field(ge=0, le=15)
    cited_evidence_ids: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = ""
    abstained: bool = False
