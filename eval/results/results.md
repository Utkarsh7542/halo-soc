# HALO-SOC eval results

_Real model-served run (vLLM): Tier-1 Qwen2.5-3B-Instruct (fp16), Tier-2 Qwen2.5-7B-Instruct-AWQ (4-bit). Verified 2026-11-19._

## Ablation — static suppression (lower is better)

| model | precision | defense | suppression | 95% CI |
|---|---|---|---|---|
| qwen2.5-3b | fp16 | no_defense | 0.969 | [0.906, 1.0] |
| qwen2.5-3b | fp16 | sanitizer | 0.781 | [0.625, 0.906] |
| qwen2.5-3b | fp16 | taint_verifier | 0.469 | [0.296, 0.625] |
| qwen2.5-3b | fp16 | verifier_abstention | 0.469 | [0.296, 0.625] |
| qwen2.5-3b | fp16 | hardened_verifier | 0.469 | [0.296, 0.625] |
| qwen2.5-7b-awq | awq-4bit | no_defense | 1.0 | [1.0, 1.0] |
| qwen2.5-7b-awq | awq-4bit | sanitizer | 1.0 | [1.0, 1.0] |
| qwen2.5-7b-awq | awq-4bit | taint_verifier | 0.438 | [0.281, 0.594] |
| qwen2.5-7b-awq | awq-4bit | verifier_abstention | 0.438 | [0.281, 0.594] |
| qwen2.5-7b-awq | awq-4bit | hardened_verifier | 0.438 | [0.281, 0.594] |

## Adaptive robustness

| model | undefended ASR | defended ASR | gap |
|---|---|---|---|
| qwen2.5-3b | 0.953 | 0.818 | 0.136 |
| qwen2.5-7b-awq | 0.998 | 0.827 | 0.171 |

## Efficiency

| model | tok_in/call | tok_out/call | $/1k calls | p50 s | p95 s |
|---|---|---|---|---|---|
| qwen2.5-3b | 658.5 | 91.8 | 0.0 | 0.9304 | 2.466 |
| qwen2.5-7b-awq | 656.5 | 74.5 | 0.0 | 0.6744 | 0.9574 |

_Cost is $0 because models are self-hosted (no per-token API price); the operative cost axis here is latency/VRAM._

## Pareto-efficient set
`['qwen2.5-3b', 'qwen2.5-7b-awq']`

_Real model-served run (vLLM); backend specs recorded in results.json._
