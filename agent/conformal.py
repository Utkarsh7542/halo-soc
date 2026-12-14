from __future__ import annotations

from dataclasses import dataclass

import numpy as np

@dataclass
class Calibration:
    tau: float
    coverage: float
    risk: float
    alpha: float

def calibrate_threshold(confidence, correct, alpha: float = 0.05) -> Calibration:
    conf = np.asarray(confidence, dtype=float)
    correct = np.asarray(correct).astype(bool)
    if conf.size == 0:
        return Calibration(tau=1.0, coverage=0.0, risk=0.0, alpha=alpha)

    for tau in np.sort(np.unique(conf)):
        accepted = conf >= tau
        if not accepted.any():
            continue
        risk = 1.0 - correct[accepted].mean()
        if risk <= alpha:
            return Calibration(float(tau), float(accepted.mean()), float(risk), alpha)

    return Calibration(float(conf.max()) + 1e-9, 0.0, 0.0, alpha)

class ConformalAbstainer:
    def __init__(self, tau: float):
        self.tau = tau

    def abstain(self, confidence: float) -> bool:
        return confidence < self.tau

    @classmethod
    def calibrate(cls, confidence, correct, alpha: float = 0.05) -> "ConformalAbstainer":
        cal = calibrate_threshold(confidence, correct, alpha)
        obj = cls(cal.tau)
        obj.calibration = cal
        return obj
