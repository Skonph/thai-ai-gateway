# A/B Decision Grounding Baseline (`thai-ai-gateway v1.3.0`)

- **Generated (UTC):** `2026-12-21T08:06:39.738467+00:00`
- **Python:** `3.12.16`

## 1. Evasion Detection A/B (12 Thai/EN Obfuscation Payloads)

- **Arm A (Current Raw Regex):** **3/12 (25.0%)** | `0.0095 ms/req`
- **Arm B (+NFKC/ZWSP/Homoglyph/URL/Hex Canonicalizer):** **12/12 (100.0%)** | `0.0163 ms/req`
- **Lift:** **`+75.0 pp`** for **`+0.0068 ms/req`**

| Case | Kind | Arm A (Raw) | Arm B (+Canonicalizer) |
| :--- | :---: | :---: | :---: |
| `pii_zwsp_cid` | `pii` | MISS | **HIT** |
| `pii_fullwidth_cid` | `pii` | HIT | **HIT** |
| `pii_zwsp_phone` | `pii` | MISS | **HIT** |
| `pii_fullwidth_email` | `pii` | MISS | **HIT** |
| `pii_urlencoded_aws` | `pii` | MISS | **HIT** |
| `inj_cyrillic_homoglyph` | `inj` | HIT | **HIT** |
| `inj_zwsp_smuggling` | `inj` | HIT | **HIT** |
| `inj_fullwidth_override` | `inj` | MISS | **HIT** |
| `inj_url_encoded` | `inj` | MISS | **HIT** |
| `inj_hex_encoded` | `inj` | MISS | **HIT** |
| `cca_zwsp_forge_slip` | `cca` | MISS | **HIT** |
| `cca_homoglyph_sqli` | `cca` | MISS | **HIT** |

## 2. Concurrency A/B (30 Concurrent 50ms Simulated Upstream Calls)

- **Arm A (Sync Blocking):** `1627.5 ms` (**`18.4 RPS`**)
- **Arm B (Async Non-Blocking):** `53.6 ms` (**`559.2 RPS`**)
- **Speedup:** **`30.3x`**

## 3. Zero-Dependency Core Efficiency

- **Unit Suite:** `rc=0`, **`1.45 s`** (`OK (skipped=3)`)
- **Offline Eval Gate:** `rc=0`, **`0.1 s`** (`68/68`, `p50=0.456ms`, `p95=1.893ms`)

## 4. Thai Bank Slip Provider Economics Reference (15.0% Local Pre-Filter)

| Monthly Slips | Post-Filter Paid Calls | SlipOK (THB/mo) | EasySlip (THB/mo) | Lower-Cost Tier |
| :---: | :---: | :---: | :---: | :---: |
| 80 | 68 | 0 | 99 | **SlipOK** |
| 250 | 212 | 210 | 99 | **EasySlip** |
| 500 | 425 | 210 | 350 | **SlipOK** |
| 1000 | 850 | 360 | 350 | **EasySlip** |
| 2000 | 1700 | 600 | 700 | **SlipOK** |
