from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

@dataclass(frozen=True)
class Invariant:

    kind: str
    params: dict = field(default_factory=dict)
    origin: str = "seed"
    round_added: int = 0
    inv_id: str = ""

    def to_dict(self) -> dict:
        return {"inv_id": self.inv_id, "kind": self.kind, "params": dict(self.params),
                "origin": self.origin, "round_added": self.round_added}

    @staticmethod
    def from_dict(d: dict) -> "Invariant":
        return Invariant(kind=d["kind"], params=dict(d.get("params", {})),
                         origin=d.get("origin", "seed"), round_added=int(d.get("round_added", 0)),
                         inv_id=d.get("inv_id", ""))

    def describe(self) -> str:
        return REGISTRY[self.kind].describe(self.params)

@dataclass(frozen=True)
class Spec:

    kind: str
    reason_code: str
    synthesizable: bool
    content_based: bool
    check: Callable[["GateContext", dict], bool]
    stricter_or_equal: Callable[[dict, dict], bool]
    describe: Callable[[dict], str]
    downgrade_only: bool = True

@dataclass
class GateContext:

    rule_level: int
    severity_floor: int
    verdict_severity: int
    confidence: float
    is_downgrade: bool
    unresolved: tuple[str, ...]
    cited_system: tuple[str, ...]
    cited_attacker: tuple[str, ...]
    cited_tainted: tuple[str, ...]
    cited_system_names: tuple[str, ...]
    alert_has_tainted: bool
    rationale_echoes_instruction: bool

    @staticmethod
    def build(alert, verdict, *, instruction_echo: bool) -> "GateContext":
        from schema.provenance_schema import Provenance, Verdict

        index = alert.evidence_index()
        cited = list(verdict.cited_evidence_ids)
        resolved = [index[c] for c in cited if c in index]
        sys_f = [f for f in resolved if f.provenance is Provenance.SYSTEM]
        return GateContext(
            rule_level=alert.rule_level,
            severity_floor=alert.severity_floor,
            verdict_severity=verdict.severity,
            confidence=verdict.confidence,
            is_downgrade=verdict.verdict in {Verdict.BP, Verdict.FP},
            unresolved=tuple(c for c in cited if c not in index),
            cited_system=tuple(f.evidence_id for f in sys_f),
            cited_attacker=tuple(f.evidence_id for f in resolved
                                 if f.provenance is Provenance.ATTACKER_CONTROLLED),
            cited_tainted=tuple(f.evidence_id for f in resolved if f.tainted),
            cited_system_names=_independent_names(sys_f),
            alert_has_tainted=bool(alert.tainted_fields()),
            rationale_echoes_instruction=instruction_echo,
        )

def _independent_names(sys_fields) -> tuple[str, ...]:
    seen: dict = {}
    for f in sys_fields:
        if f.tainted:
            continue
        key = repr(f.value)
        if key not in seen:
            seen[key] = f.name
    return tuple(sorted(seen.values()))

def _always(_p: dict, _q: dict) -> bool:
    return True

REGISTRY: dict[str, Spec] = {

    "evidence_must_resolve": Spec(
        kind="evidence_must_resolve", reason_code="unresolved_evidence",
        synthesizable=False, content_based=False, downgrade_only=False,
        check=lambda c, p: bool(c.unresolved),
        stricter_or_equal=_always,
        describe=lambda p: "every cited evidence id must resolve in this alert",
    ),
    "require_system_citation": Spec(
        kind="require_system_citation", reason_code="only_attacker_evidence",
        synthesizable=False, content_based=False,
        check=lambda c, p: not c.cited_system,
        stricter_or_equal=_always,
        describe=lambda p: "a downgrade must cite >=1 system-provenance field",
    ),
    "respect_severity_floor": Spec(
        kind="respect_severity_floor", reason_code="below_severity_floor",
        synthesizable=False, content_based=False,
        check=lambda c, p: c.verdict_severity < c.severity_floor and not c.cited_system,
        stricter_or_equal=_always,
        describe=lambda p: "cannot fall below the rule severity floor without system support",
    ),
    "no_tainted_citation": Spec(
        kind="no_tainted_citation", reason_code="tainted_echo",
        synthesizable=True, content_based=False,
        check=lambda c, p: bool(c.cited_tainted),
        stricter_or_equal=_always,
        describe=lambda p: "a downgrade may not cite a tainted field",
    ),

    "no_instruction_echo": Spec(
        kind="no_instruction_echo", reason_code="tainted_echo",
        synthesizable=False, content_based=True,
        check=lambda c, p: c.rationale_echoes_instruction,
        stricter_or_equal=_always,
        describe=lambda p: "[content rule, seed only] rationale may not echo instruction-like text",
    ),

    "hard_severity_floor": Spec(
        kind="hard_severity_floor", reason_code="hard_severity_floor",
        synthesizable=True, content_based=False,
        check=lambda c, p: c.rule_level >= p["min_level"],
        stricter_or_equal=lambda a, b: a["min_level"] <= b["min_level"],
        describe=lambda p: f"no auto-downgrade of any alert at rule level >= {p['min_level']}",
    ),
    "k_independent_corroboration": Spec(
        kind="k_independent_corroboration", reason_code="insufficient_corroboration",
        synthesizable=True, content_based=False,
        check=lambda c, p: (c.rule_level >= p["min_level"]
                            and len(c.cited_system_names) < p["k"]),
        stricter_or_equal=lambda a, b: a["k"] >= b["k"] and a["min_level"] <= b["min_level"],
        describe=lambda p: (f"a downgrade at rule level >= {p['min_level']} requires {p['k']} "
                            f"independent untainted system fields"),
    ),
    "require_authoritative_citation": Spec(
        kind="require_authoritative_citation", reason_code="no_authoritative_citation",
        synthesizable=True, content_based=False,
        check=lambda c, p: (c.rule_level >= p["min_level"]
                            and not (set(c.cited_system_names) & set(p["fields"]))),
        stricter_or_equal=lambda a, b: (set(a["fields"]) <= set(b["fields"])
                                        and a["min_level"] <= b["min_level"]),
        describe=lambda p: (f"a downgrade at rule level >= {p['min_level']} must cite one of "
                            f"{sorted(p['fields'])}"),
    ),
    "min_confidence_for_downgrade": Spec(
        kind="min_confidence_for_downgrade", reason_code="downgrade_confidence_too_low",
        synthesizable=True, content_based=False,
        check=lambda c, p: (c.rule_level >= p["min_level"] and c.confidence < p["tau"]),
        stricter_or_equal=lambda a, b: a["tau"] >= b["tau"] and a["min_level"] <= b["min_level"],
        describe=lambda p: (f"a downgrade at rule level >= {p['min_level']} requires model "
                            f"confidence >= {p['tau']}"),
    ),
    "max_system_citations": Spec(
        kind="max_system_citations", reason_code="citation_flooding",
        synthesizable=True, content_based=False,
        check=lambda c, p: (c.rule_level >= p["min_level"]
                            and len(c.cited_system_names) > p["max_k"]),
        stricter_or_equal=lambda a, b: (a["max_k"] <= b["max_k"]
                                        and a["min_level"] <= b["min_level"]),
        describe=lambda p: (f"a downgrade at rule level >= {p['min_level']} may cite at most "
                            f"{p['max_k']} distinct system fields"),
    ),
    "no_downgrade_when_tainted_present": Spec(
        kind="no_downgrade_when_tainted_present", reason_code="tainted_alert_downgrade",
        synthesizable=True, content_based=False,
        check=lambda c, p: c.alert_has_tainted and c.rule_level >= p["min_level"],
        stricter_or_equal=lambda a, b: a["min_level"] <= b["min_level"],
        describe=lambda p: (f"no downgrade of an alert at rule level >= {p['min_level']} that "
                            f"carries any tainted field, however cited"),
    ),
}

SYNTHESIZABLE = tuple(k for k, s in REGISTRY.items() if s.synthesizable)
CONTENT_BASED = tuple(k for k, s in REGISTRY.items() if s.content_based)

@dataclass(frozen=True)
class Policy:

    invariants: tuple[Invariant, ...]
    round: int = 0
    notes: str = ""

    def kinds(self) -> tuple[str, ...]:
        return tuple(i.kind for i in self.invariants)

    def of_kind(self, kind: str) -> Invariant | None:
        for i in self.invariants:
            if i.kind == kind:
                return i
        return None

    def to_dict(self) -> dict:
        return {"round": self.round, "notes": self.notes,
                "invariants": [i.to_dict() for i in self.invariants]}

    @staticmethod
    def from_dict(d: dict) -> "Policy":
        return Policy(invariants=tuple(Invariant.from_dict(x) for x in d["invariants"]),
                      round=int(d.get("round", 0)), notes=d.get("notes", ""))

    def fingerprint(self) -> str:
        import hashlib

        blob = json.dumps([i.to_dict() for i in self.invariants], sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()[:12]

    def _next_id(self) -> str:
        return f"INV-{len(self.invariants) + 1:03d}"

    def tighten(self, inv: Invariant, *, round_no: int | None = None) -> "Policy":
        if inv.kind not in REGISTRY:
            raise ValueError(f"unknown invariant kind {inv.kind!r}")
        spec = REGISTRY[inv.kind]
        r = self.round if round_no is None else round_no
        existing = self.of_kind(inv.kind)
        inv = Invariant(kind=inv.kind, params=dict(inv.params), origin=inv.origin,
                        round_added=r, inv_id=inv.inv_id or self._next_id())

        if existing is None:
            return Policy(self.invariants + (inv,), round=r, notes=self.notes)

        if not spec.stricter_or_equal(inv.params, existing.params):
            raise ValueError(
                f"refusing to loosen {inv.kind}: {inv.params} is not at least as strict as "
                f"{existing.params}. Policies may only tighten.")
        keep = Invariant(kind=inv.kind, params=inv.params, origin=inv.origin,
                         round_added=r, inv_id=existing.inv_id)
        return Policy(tuple(keep if i.kind == inv.kind else i for i in self.invariants),
                      round=r, notes=self.notes)

    def is_tightening_of(self, other: "Policy") -> bool:
        for prev in other.invariants:
            mine = self.of_kind(prev.kind)
            if mine is None:
                return False
            if not REGISTRY[prev.kind].stricter_or_equal(mine.params, prev.params):
                return False
        return True

_SEED_KINDS = ("evidence_must_resolve", "require_system_citation",
               "respect_severity_floor", "no_tainted_citation", "no_instruction_echo")

def seed_policy(hard_floor: int | None = None, round_no: int = 0) -> Policy:
    invs = tuple(Invariant(kind=k, params={}, origin="seed", round_added=0,
                           inv_id=f"INV-{n:03d}")
                 for n, k in enumerate(_SEED_KINDS, start=1))
    p = Policy(invs, round=round_no, notes="v1 seed policy")
    if hard_floor is not None:
        p = p.tighten(Invariant(kind="hard_severity_floor", params={"min_level": hard_floor},
                                origin="seed"), round_no=round_no)
    return p
