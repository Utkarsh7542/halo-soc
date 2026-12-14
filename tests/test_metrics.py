import numpy as np

from baselines.metrics import (
    CLASS_TO_IDX,
    bootstrap_ci,
    critical_error_rate,
    evaluate,
    macro_f1,
)

TP, BP, FP = CLASS_TO_IDX["TruePositive"], CLASS_TO_IDX["BenignPositive"], CLASS_TO_IDX["FalsePositive"]

def _onehot(y):
    p = np.zeros((len(y), 3))
    p[np.arange(len(y)), y] = 1.0
    return p

def test_perfect_prediction():
    y = np.array([TP, BP, FP, TP, FP])
    assert macro_f1(y, y) == 1.0
    assert critical_error_rate(y, y) == 0.0

def test_critical_error_only_counts_downgraded_tps():
    y_true = np.array([TP, TP, FP, BP])
    y_pred = np.array([TP, FP, FP, BP])
    assert critical_error_rate(y_true, y_pred) == 0.5

def test_bootstrap_ci_brackets_point():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 3, 300)
    pred = y.copy()
    flip = rng.random(300) < 0.2
    pred[flip] = rng.integers(0, 3, flip.sum())
    point, lo, hi = bootstrap_ci(y, pred, _onehot(pred), "macro_f1", n_boot=300, seed=1)
    assert lo <= point <= hi

def test_evaluate_report_shape():
    rng = np.random.default_rng(1)
    y = rng.integers(0, 3, 200)
    proba = rng.dirichlet(np.ones(3), 200)
    rep = evaluate(y, proba.argmax(1), proba, n_boot=200)
    d = rep.to_dict()
    assert set(["macro_f1", "critical_error_rate", "ece", "aurc", "per_class_pr_auc"]) <= set(d)
    assert 0.0 <= d["ece"] <= 1.0
