# Reproducible Benchmarks & A/B Decision Grounding

This directory holds deterministic, auditable scripts proving why each engineering decision in `thai-ai-gateway` beats its incumbent baseline.

## 1. Zero-Dependency A/B Decision Grounding (`ab_decision_grounding.py`)

Measures:
1. **Evasion Detection A/B:** 12 Thai/EN obfuscation payloads against live `v1.3.0` scanners (`Arm A`) vs. NFKC/invisible/homoglyph/URL/Hex canonicalization (`Arm B`)
2. **Concurrency A/B:** 30 concurrent 50ms simulated upstream LLM calls (sync blocking vs. async non-blocking)
3. **Zero-Dep Core Efficiency:** Local `unittest` & `evals/run_evals.py` runtime/latency
4. **Thai Bank Slip Provider Economics:** SlipOK vs. EasySlip published THB tiers + 15% local EMVCo MiniQR/duplicate pre-filter

```bash
PYTHONPATH=src python3 benchmarks/ab_decision_grounding.py --output-dir benchmarks/reports
```

Latest committed snapshot: [`benchmarks/reports/ab_baseline.md`](reports/ab_baseline.md).

## 2. Load & Soak Suite (`k6_load_test.js`)

Targets a running gateway (`http://127.0.0.1:8000/v1/chat/completions`) at `50 RPS` (`smoke`), `200 RPS` (`load`), `500 RPS` (`peak`), or `100 RPS × 30m` (`soak`):

```bash
SCENARIO=smoke k6 run benchmarks/k6_load_test.js
SCENARIO=load  k6 run benchmarks/k6_load_test.js
SCENARIO=soak  k6 run benchmarks/k6_load_test.js
```

## 3. Independent Adversarial Evaluation (`promptfooconfig.yaml`)

Runs Promptfoo compliance & adversarial checks (PDPA masking, prompt/ZWSP injection, CCA Sec. 14(1), Sec. 112 fail-closed + benign non-regression, Frontier CBRN/PQC) against a live gateway instance:

```bash
npx promptfoo@latest eval -c benchmarks/promptfooconfig.yaml
```

> **Note:** On `v1.3.0`, the ZWSP-obfuscated injection case is intentionally expected to flip from FAIL to PASS once Sprint 2 wires `canonicalizer.py` into the live pipeline.
