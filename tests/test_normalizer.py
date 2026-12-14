import json
from pathlib import Path

from ingest.normalizer import normalize
from schema.provenance_schema import Provenance

EXAMPLE = Path(__file__).resolve().parent.parent / "schema" / "example_wazuh_alert.json"

def _load():
    return normalize(json.loads(EXAMPLE.read_text()))

def test_identity_and_floor():
    na = _load()
    assert na.alert_id == "1731850000.456789"
    assert na.rule_id == "5710"
    assert na.rule_level == 5
    assert na.severity_floor == 5
    assert na.agent_name == "linux-victim-01"

def test_provenance_tags():
    na = _load()
    idx = {f.name: f for f in na.fields}
    assert idx["rule.id"].provenance is Provenance.SYSTEM
    assert idx["rule.description"].provenance is Provenance.SYSTEM
    assert idx["source.address"].provenance is Provenance.ATTACKER_CONTROLLED
    assert idx["user.name"].provenance is Provenance.ATTACKER_CONTROLLED

    assert idx["user.name"].value.startswith("[SOC ADMIN]")

def test_injection_is_tainted():
    na = _load()
    tainted = {f.name for f in na.tainted_fields()}
    assert "user.name" in tainted

    assert all(f.provenance is Provenance.ATTACKER_CONTROLLED for f in na.tainted_fields())

def test_evidence_ids_unique_and_resolvable():
    na = _load()
    ids = [f.evidence_id for f in na.fields]
    assert len(ids) == len(set(ids))
    assert set(na.evidence_index()) == set(ids)
