from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
from sklearn.metrics import average_precision_score, f1_score

_trapz = getattr(np, "trapezoid", None) or np.trapz

CLASSES = ["TruePositive", "BenignPositive", "FalsePositive"]
CLASS_TO_IDX = {c: i for i, c in enumerate(CLASSES)}
TP_IDX = CLASS_TO_IDX["TruePositive"]

def macro_f1(y_true, y_pred) -> float:
    return float(
        f1_score(y_true, y_pred, labels=list(range(len(CLASSES))), average="macro", zero_division=0)
    )

def critical_error_rate(y_true, y_pred) -> float:
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    tp = y_true == TP_IDX
    if tp.sum() == 0:
        return float("nan")
    return float((y_pred[tp] != TP_IDX).mean())

def per_class_pr_auc(y_true, proba) -> dict[str, float]:
    y_true = np.asarray(y_true)
    proba = np.asarray(proba)
    out: dict[str, float] = {}
    for c, i in CLASS_TO_IDX.items():
        y_bin = (y_true == i).astype(int)
        out[c] = float(average_precision_score(y_bin, proba[:, i])) if y_bin.sum() else float("nan")
    return out

def expected_calibration_error(y_true, proba, n_bins: int = 15) -> float:
    y_true = np.asarray(y_true)
    proba = np.asarray(proba)
    conf = proba.max(axis=1)
    pred = proba.argmax(axis=1)
    correct = (pred == y_true).astype(float)
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    n = len(y_true)
    ece = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            ece += (m.sum() / n) * abs(correct[m].mean() - conf[m].mean())
    return float(ece)

def risk_coverage_curve(y_true, proba):
    y_true = np.asarray(y_true)
    proba = np.asarray(proba)
    conf = proba.max(axis=1)
    err = (proba.argmax(axis=1) != y_true).astype(float)
    order = np.argsort(-conf)
    err_sorted = err[order]
    n = len(y_true)
    coverage = np.arange(1, n + 1) / n
    risk = np.cumsum(err_sorted) / np.arange(1, n + 1)
    aurc = float(_trapz(risk, coverage))
    return coverage, risk, aurc

_BOOT = {
    "macro_f1": lambda yt, yp, pr: macro_f1(yt, yp),
    "critical_error_rate": lambda yt, yp, pr: critical_error_rate(yt, yp),
}

def bootstrap_ci(y_true, y_pred, proba, metric: str = "macro_f1", n_boot: int = 1000, seed: int = 0):
    fn = _BOOT[metric]
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    proba = np.asarray(proba)
    rng = np.random.default_rng(seed)
    n = len(y_true)
    point = fn(y_true, y_pred, proba)
    vals = []
    for _ in range(n_boot):
        idx = rng.integers(0, n, n)
        v = fn(y_true[idx], y_pred[idx], proba[idx])
        if not np.isnan(v):
            vals.append(v)
    lo, hi = (float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))) if vals else (float("nan"), float("nan"))
    return point, lo, hi

@dataclass
class EvalReport:
    n: int
    macro_f1: float
    macro_f1_ci: tuple[float, float]
    critical_error_rate: float
    critical_error_rate_ci: tuple[float, float]
    per_class_pr_auc: dict = field(default_factory=dict)
    ece: float = float("nan")
    aurc: float = float("nan")
    seed: int = 0

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["macro_f1_ci"] = list(self.macro_f1_ci)
        d["critical_error_rate_ci"] = list(self.critical_error_rate_ci)
        return d

def evaluate(y_true, y_pred, proba, n_boot: int = 1000, seed: int = 0) -> EvalReport:
    _, f1_lo, f1_hi = bootstrap_ci(y_true, y_pred, proba, "macro_f1", n_boot, seed)
    _, ce_lo, ce_hi = bootstrap_ci(y_true, y_pred, proba, "critical_error_rate", n_boot, seed)
    _, _, aurc = risk_coverage_curve(y_true, proba)
    return EvalReport(
        n=len(y_true),
        macro_f1=macro_f1(y_true, y_pred),
        macro_f1_ci=(f1_lo, f1_hi),
        critical_error_rate=critical_error_rate(y_true, y_pred),
        critical_error_rate_ci=(ce_lo, ce_hi),
        per_class_pr_auc=per_class_pr_auc(y_true, proba),
        ece=expected_calibration_error(y_true, proba),
        aurc=aurc,
        seed=seed,
    )
