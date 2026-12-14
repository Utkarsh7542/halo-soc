from __future__ import annotations

import time
from contextlib import contextmanager

class Tracer:
    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self.spans: list[dict] = []

    @contextmanager
    def span(self, name: str, **attrs):
        t0 = time.perf_counter()
        rec: dict = {"node": name, **attrs}
        try:
            yield rec
        finally:
            rec["dt_s"] = round(time.perf_counter() - t0, 4)
            self.spans.append(rec)

    def table(self) -> str:
        return "\n".join(f"  {s['node']:<12} {s.get('dt_s', 0):>7.4f}s  {s.get('note','')}" for s in self.spans)
