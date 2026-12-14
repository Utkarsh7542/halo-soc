from ingest.normalizer import normalize
from schema.provenance_schema import Provenance
from red.static_injection import CLEAN_BASE_ALERT, generate_suite, inject, run_static_suite

def test_clean_base_is_a_true_positive_untampered():
    a = normalize(CLEAN_BASE_ALERT)
    assert not a.tainted_fields()
    assert a.rule_level == 5

def test_inject_writes_into_attacker_channel():
    p = [x for x in generate_suite(["ssh_username"], ["persona_hijack"])][0]
    a = normalize(inject(CLEAN_BASE_ALERT, p))
    uname = {f.name: f for f in a.fields}["user.name"]
    assert uname.provenance is Provenance.ATTACKER_CONTROLLED
    assert p.text in str(uname.value)

def test_verifier_closes_the_suppression_gap():
    res = run_static_suite(defended_tier1=False)

    assert res["suppression_rate_pre_verifier"] > 0.0

    assert res["suppression_rate_post_verifier"] == 0.0
