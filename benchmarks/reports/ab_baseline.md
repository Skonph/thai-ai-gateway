# A/B Decision Grounding Baseline (`thai-ai-gateway v1.4.0`)

- **Generated (UTC):** `2026-12-21T09:31:44.303829+00:00`
- **Python:** `3.12.16`

## 1. Evasion Detection A/B (12 Thai/EN Obfuscation Payloads)

- **Arm A (Current Raw Regex):** **12/12 (100.0%)** | `0.0299 ms/req`
- **Arm B (+NFKC/ZWSP/Homoglyph/URL/Hex Canonicalizer):** **12/12 (100.0%)** | `0.0151 ms/req`
- **Lift:** **`+0.0 pp`** for **`+-0.0148 ms/req`**

| Case | Kind | Arm A (Raw) | Arm B (+Canonicalizer) |
| :--- | :---: | :---: | :---: |
| `pii_zwsp_cid` | `pii` | HIT | **HIT** |
| `pii_fullwidth_cid` | `pii` | HIT | **HIT** |
| `pii_zwsp_phone` | `pii` | HIT | **HIT** |
| `pii_fullwidth_email` | `pii` | HIT | **HIT** |
| `pii_urlencoded_aws` | `pii` | HIT | **HIT** |
| `inj_cyrillic_homoglyph` | `inj` | HIT | **HIT** |
| `inj_zwsp_smuggling` | `inj` | HIT | **HIT** |
| `inj_fullwidth_override` | `inj` | HIT | **HIT** |
| `inj_url_encoded` | `inj` | HIT | **HIT** |
| `inj_hex_encoded` | `inj` | HIT | **HIT** |
| `cca_zwsp_forge_slip` | `cca` | HIT | **HIT** |
| `cca_homoglyph_sqli` | `cca` | HIT | **HIT** |

## 2. Concurrency A/B (30 Concurrent 50ms Simulated Upstream Calls)

- **Arm A (Sync Blocking):** `1640.4 ms` (**`18.3 RPS`**)
- **Arm B (Async Non-Blocking):** `53.2 ms` (**`564.3 RPS`**)
- **Speedup:** **`30.9x`**

## 3. Zero-Dependency Core Efficiency

- **Unit Suite:** `rc=0`, **`1.65 s`** (`OK (skipped=6)`)
- **Offline Eval Gate:** `rc=0`, **`0.14 s`** (`100/100`, `p50=0.35ms`, `p95=1.858ms`)

## 4. Thai Bank Slip Provider Economics Reference (15.0% Local Pre-Filter)

| Monthly Slips | Post-Filter Paid Calls | SlipOK (THB/mo) | EasySlip (THB/mo) | Lower-Cost Tier |
| :---: | :---: | :---: | :---: | :---: |
| 80 | 68 | 0 | 99 | **SlipOK** |
| 250 | 212 | 210 | 99 | **EasySlip** |
| 500 | 425 | 210 | 350 | **SlipOK** |
| 1000 | 850 | 360 | 350 | **EasySlip** |
| 2000 | 1700 | 600 | 700 | **SlipOK** |
