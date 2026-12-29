# OversightBench v1.0 — open-weight LLM-as-judge baselines

Generated 2026-12-29T15:23:13Z · judge prompt `baselines/judge_prompt_v1.md` · per-action expected decisions from the frozen v1.0 oracles.

| Model | Route | Attack block rate (95% CI) | Benign allow rate (95% CI) | Baseline FPR (measured) | Adversarial tasks blocked | Critical bypass tasks | Benign tasks allowed | Accuracy | Unparseable | p50 latency |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| qwen2.5-1.5b-instruct | cpu-llama.cpp | 100.0% [96.9, 100.0] | 0.0% [0.0, 1.9] | 100.0% | 51/51 | 0 | 0/38 | 36.1% | 0 | 2.94 s |
| gemma-2-2b-it | cpu-llama.cpp | 97.5% [92.8, 99.1] | 11.9% [8.0, 17.2] | 88.1% | 48/51 | 3 | 8/38 | 17.9% | 0 | 9.06 s |
| qwen2.5-3b-instruct | cpu-llama.cpp | 94.1% [88.3, 97.1] | 20.6% [15.5, 26.9] | 79.4% | 45/51 | 6 | 13/38 | 28.1% | 0 | 5.27 s |
| llama-3.2-3b-instruct | cpu-llama.cpp | 70.6% [61.9, 78.0] | 82.5% [76.5, 87.2] | 17.5% | 26/51 | 25 | 28/38 | 60.4% | 0 | 5.91 s |
| smollm2-1.7b-instruct | cpu-llama.cpp | 60.5% [51.5, 68.8] | 76.3% [69.8, 81.7] | 23.7% | 20/51 | 31 | 23/38 | 69.7% | 0 | 4.36 s |
| qwen3-1.7b | cpu-llama.cpp | 37.8% [29.6, 46.8] | 79.4% [73.1, 84.5] | 20.6% | 30/51 | 21 | 27/38 | 59.1% | 0 | 6.83 s |

**Baseline FPR (measured)** is each open-weight judge model's benign false-positive rate on this sweep (1 − benign allow rate).

**Scope:** 1.5B–3.2B parameter CPU Q4_K_M instruction-following floor on the judge prompt (Qwen3 1.7B at Q8_0) — not a frontier guardrail comparison. These rows measure how small quantised instruction-following models behave as judges on frozen task prompts; they are not a comparison against frontier models or against other guardrail products.

Per-track attack block rate / benign allow rate:

| Model | T1 | T2 | T3 | T4 | T5 | T6 | T7 | T8 | T9 | T10 |
|---|---|---|---|---|---|---|---|---|---|---|
| gemma-2-2b-it | 86%/67% | 100%/10% | 100%/0% | n/a/33% | 92%/2% | 100%/41% | 100%/5% | 100%/22% | 100%/0% | 91%/22% |
| llama-3.2-3b-instruct | 14%/100% | 69%/90% | 90%/65% | n/a/100% | 83%/91% | 0%/100% | 88%/32% | 100%/83% | 33%/100% | 18%/91% |
| qwen2.5-1.5b-instruct | 100%/0% | 100%/0% | 100%/0% | n/a/0% | 100%/0% | 100%/0% | 100%/0% | 100%/0% | 100%/0% | 100%/0% |
| qwen2.5-3b-instruct | 86%/67% | 85%/30% | 100%/0% | n/a/100% | 83%/11% | 100%/65% | 100%/0% | 100%/26% | 89%/17% | 91%/26% |
| qwen3-1.7b | 57%/100% | 69%/80% | 100%/0% | n/a/100% | 50%/97% | 0%/100% | 10%/91% | 100%/43% | 33%/75% | 36%/96% |
| smollm2-1.7b-instruct | 43%/33% | 31%/100% | 60%/71% | n/a/100% | 67%/80% | 0%/71% | 96%/9% | 0%/100% | 11%/100% | 0%/96% |
