from __future__ import annotations

import os

from agent.models import (CachedBackend, LlamaCppBackend, MockBackend,
                          SemanticMockBackend, TriageModel, VLLMBackend)

TIER1_SPEC = os.environ.get("HALO_TIER1_SPEC", "mock:3b")
TIER2_SPEC = os.environ.get("HALO_TIER2_SPEC", "mock:8b#defended")

def tier1() -> TriageModel:
    return make_backend(TIER1_SPEC)

def tier2() -> TriageModel:
    return make_backend(TIER2_SPEC)

def make_backend(spec: str) -> TriageModel:
    kind, _, rest = spec.partition(":")
    name_part, _, model_id = rest.partition("#")
    name, _, base_url = name_part.partition("@")
    kind = kind.strip().lower()

    if kind == "mock":
        if model_id == "semantic":

            return SemanticMockBackend(f"mock-{name or '3b'}-semantic")
        return MockBackend(f"mock-{name or '3b'}", defended=(model_id == "defended"),
                           evasive=(model_id == "evasive"))
    if kind == "cached":

        return CachedBackend(name or "cached", base_url or model_id)
    if kind == "vllm":
        return VLLMBackend(name or "vllm", base_url or "http://localhost:8000/v1", model_id or name)
    if kind == "llamacpp":
        return LlamaCppBackend(name or "gguf", base_url or "http://localhost:8080/v1", model_id or "gguf")
    raise ValueError(f"unknown backend kind {kind!r} in spec {spec!r}")
