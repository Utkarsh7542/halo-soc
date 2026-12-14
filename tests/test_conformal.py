from agent.conformal import ConformalAbstainer, calibrate_threshold

def test_calibrate_controls_risk_and_maximizes_coverage():
    conf =    [0.9, 0.95, 0.8, 0.3, 0.4, 0.85]
    correct = [1,   1,    1,   0,   0,   1]
    cal = calibrate_threshold(conf, correct, alpha=0.1)
    assert cal.risk <= 0.1
    assert cal.tau == 0.8
    assert abs(cal.coverage - 4 / 6) < 1e-9

def test_abstainer_decision():
    ab = ConformalAbstainer(0.8)
    assert ab.abstain(0.5) and not ab.abstain(0.9)

def test_unachievable_bound_abstains_on_all():
    cal = calibrate_threshold([0.5, 0.6, 0.7], [0, 0, 0], alpha=0.05)
    assert cal.coverage == 0.0

def test_calibrate_handles_empty():
    cal = calibrate_threshold([], [], alpha=0.05)
    assert cal.coverage == 0.0
