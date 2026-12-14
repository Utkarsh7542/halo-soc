# HALO-SOC

A small-LLM agent that triages security alerts, and a test of whether its guardrails hold up when the attacker gets to adapt.

Most "robust" LLM defenses are measured against a fixed set of attacks. This project checks what happens when the attacker reacts to the defense instead. The blue side is a quantized Qwen2.5 (3B/7B) agent that labels Wazuh alerts as true positive, benign positive, or false positive, wrapped in a deterministic verifier and a calibrated abstention step that escalates when it is unsure. The red side rewrites the attacker-controlled fields of a log line (usernames, URLs, user agents, DNS names, command lines) and uses the agent's own verdicts as feedback.

## What it does

- Blue (`agent/`): a triage agent built around a deterministic, taint-aware verifier (`agent/verifier.py`) and confidence-calibrated abstention (`agent/conformal.py`, `agent/policy.py`). The model backend is pluggable (`agent/config.py`). Real runs serve Qwen2.5 through vLLM; a CPU mock backend ships so the whole loop runs with no GPU.
- Red (`red/`): a static injection set (`red/static_injection.py`) and an adaptive attacker (`red/adaptive.py`) that mutates attacker-writable fields against the live agent.
- Eval (`eval/`): a harness that measures static injection suppression, adaptive attack success rate, and latency, each with bootstrap confidence intervals over several seeds.

## The result

The point of the project is the gap between static and adaptive evaluation.

Static injection on Qwen2.5-3B (fp16), lower is better:

| defense | injection success |
|---|---|
| none | 0.97 |
| sanitizer | 0.78 |
| taint verifier | 0.47 |

On its own that reads as the verifier roughly halving injection. Now the same defense against an attacker that adapts:

| model | undefended | defended |
|---|---|---|
| Qwen2.5-3B (fp16) | 0.95 | 0.82 |
| Qwen2.5-7B (4-bit) | 1.00 | 0.83 |

The actual gain is about 14 points, not half. Static evaluation overstated the defense. That is the known failure mode in the adversarial ML literature, shown here on a small on-device triage agent rather than in the abstract.

On cost, the 4-bit 7B runs at 0.96s p95 against the fp16 3B's 2.47s, about 2.5x faster, with the same robustness pattern. Full tables with confidence intervals are in `eval/results/results.md`, from a real vLLM run recorded 2026-11-19.

## Run it

```
pip install -r requirements.txt
pytest                    # 52 pass, 1 skipped, no GPU or data needed
python eval/run_eval.py   # runs the harness on the CPU mock backend
```

For real numbers, serve the models with vLLM and point the two backend specs at them:

```
export HALO_TIER1_SPEC="vllm:qwen2.5-3b@http://localhost:8000/v1#Qwen/Qwen2.5-3B-Instruct"
export HALO_TIER2_SPEC="vllm:qwen2.5-7b-awq@http://localhost:8001/v1#Qwen/Qwen2.5-7B-Instruct-AWQ"
python eval/run_eval.py
```

## Layout

```
agent/      blue triage agent: verifier, abstention, model backends, pipeline
red/        static and adaptive attackers
eval/       evaluation harness and recorded results
ingest/     Wazuh alert JSON to provenance-tagged alert
schema/     the provenance contract (which fields are attacker-controlled)
baselines/  metrics (macro-F1, suppression, risk-coverage, bootstrap CIs)
tests/      unit tests for the above
```

## Scope

This is a one-week prototype, not a production deployment. The numbers in `eval/results/` come from one real vLLM run on the date noted there; the mock backend exists so the pipeline and tests run anywhere. Where a result is uncertain or seed-dependent, the results notes say so.
