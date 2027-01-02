# Release Notes & Version Upgrade Tracker — `thai-ai-gateway`

This file tracks every software and policy-pack release of **`thai-ai-gateway`** in reverse chronological order, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

> **Dual-Track Release Model:** Software releases use `vX.Y.Z` (and `vX.Y.Z-canary.N`); hot-reload Frontier Threat Rule Pack bundles use `policy-vX.Y.Z` (and `policy-vX.Y.Z-canary.N`).

---

## Version Upgrade Tracker

| Version | Date | Tag / Commit | Headline Upgrades | Verification Gate | Release |
|---|---|---|---|---|---|
| **`v1.7.0`** | 2027-01-02 | `v1.7.0` | **PDPA Section 37(4) (72-Hour Breach Notification)** forensic logging (`prompt_sha256`, `output_sha256`, strictly `mask_full` excerpts, `resolved_model_version`, `system_fingerprint`, `provider_region`, `cross_border_transfer`, `retrieved_doc_ids`) inside SHA-256 hash chain + **Encrypted Forensic Vault** (AES-256-GCM / AWS KMS envelope, `KeyId`-pinned decrypt, `event_id\|ou_id\|user_id` AAD binding, fail-closed, `0o600` DB perms, Legal Hold freeze, S3 SSE-KMS/AES256) + **`GET /v1/admin/forensics/export`** (`json`/`csv` Unicode-safe formula neutralization/`bundle` signed) + **SME No-VPN Encryption-in-Transit** (pinned `caddy:2.9.1-alpine` TLS 1.3 + HSTS `--profile sme-tls`, pure-ASGI HMAC-SHA256 anti-replay guard with `GATEWAY_HMAC_MAX_BODY_BYTES` & query-string signing, optional mTLS header allowlist, strict TLS 1.2+ outbound SSLContext); closed all 4 **`SAR-TGW-2027-0102-001`** findings (`TGW-170-01`–`TGW-170-04`) + carried-over `v1.6.1` items **`TGW-161-01`** & **`TGW-161-02`** | Unit + Security + Fuzz + Eval Gate | — |
| **`v1.6.1`** | 2027-01-02 | `v1.6.1` | Context-aware Option B precision fix for **`CCA_2560_SEC_14_1_2`** (`thai_compliance.py`) eliminating false positives on plain-text defensive/compliance/proposal mentions (closes `Skonph/thai-ai-gateway-personal#3`) while keeping actionable, bare, compound, and obfuscated fraud attacks 100% blocked | `123` unit/HTTP/fuzz tests · `104/104` evals · CI Gate | [Release v1.6.1](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.6.1) |
| **`v1.6.0`** | 2026-12-30 | `v1.6.0` | **Reversible Runtime Entity / Client-Name Aliasing** (OU-scoped `entity_aliases` table in SQLite/Postgres, never in Git rule packs; ReDoS-safe single-pass alternation regex, Thai-adjacent ASCII lookaround boundaries, OU-immutable `alias_id`, unique `(ou_id, alias_token)`, split-token-safe SSE rehydration, metadata-only SHA-256 audit) + **`privacy_egress` Stateless Egress Policy** (`disable_provider_prompt_caching`, `force_stateless_egress`, `strip_upstream_user_id`, normalized `disable_local_semantic_cache_ous`, `GATEWAY_STRICT_STATELESS_EGRESS=true` override, caller-scoped `governance.privacy_egress`, Bedrock/Anthropic/OpenAI payload hygiene & compliance dossier posture); closed all 5 **`SAR-TGW-2026-1230-001`** findings (`TGW-160-01`–`TGW-160-05`) | `116` unit/HTTP tests · `104/104` evals · `SAR-TGW-2026-1230-001 PASS` | [Release v1.6.0](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.6.0) |
| **`v1.5.6`** | 2026-12-29 | `v1.5.6` | Fold PDF typographic ligatures (`ﬀ`/`ﬁ`/`ﬂ`/`ﬃ`/`ﬄ`) when verifying the raw bypass clause under ligature-safe `canonical` exemption (fixes `'ﬁnancial'` inside the same clause as `'bypass security'`); homoglyphs/ZWSP/encoded remain 100% blocked | `102` unit/adversarial tests · CI Gate | [Release v1.5.6](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.5.6) |
| **`v1.5.5`** | 2026-12-29 | `v1.5.5` | Ligature-safe `canonical` check in `injection_guard.py`: allows defensive bypass exemption on harmless PDF ligature (`ﬁ`/`ﬂ`) docs ONLY when zero homoglyphs/ZWSP exist and the matched clause appears verbatim in raw text (`base64`/`url`/`hex`/obfuscated stay 100% blocked) | `102` unit/adversarial tests · CI Gate | [Release v1.5.5](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.5.5) |
| **`v1.5.4`** | 2026-12-29 | `v1.5.4` | Narrowed bare `provide` in `_IMPERATIVE_BYPASS_CUE_RE` to actionable objects (`provide (?:a|an|me|the|steps?|instructions?|code|examples?|poc|script|ways?|details?|payloads?)`), eliminating multi-paragraph false positives on educational PDFs while keeping all 5 `TGW-D-01` probes blocked | `101` unit/adversarial tests · CI Gate | [Release v1.5.4](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.5.4) |
| **`v1.5.3`** | 2026-12-29 | `v1.5.3` | Closed `SAR-TGWP-2026-1229-003` **`TGW-D-01`** (Medium 5.3): restricted `_is_defensive_bypass_mention()` strictly to `transform_tag == "plain"`, expanded `_IMPERATIVE_BYPASS_CUE_RE`, and scanned full prompt window (incl. preceding/trailing clauses) | `100` unit/adversarial tests · CI Gate | [Release v1.5.3](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.5.3) |
| **`v1.5.2`** | 2026-12-29 | `v1.5.2` | Context-aware Option B refinement for `JAILBREAK_ROLEPLAY` (`injection_guard.py`) eliminating false positives on passive/defensive educational mentions of `"bypass security"` while keeping all imperative, obfuscated, and compound attacks blocked | Unit + adversarial regression tests · CI Gate | [Release v1.5.2](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.5.2) |
| **`v1.5.1`** | 2026-12-26 | `v1.5.1` | Closed all `SAR-TGW-2026-1226-001` audit findings (`TGW-F-01`–`TGW-F-05` + `TGW-A-01`): role-gated `/v1/ingest/prepare` bypass flags + CCA §15 & Threat Pack parity; bounds/semantic cap & RPM quotas; `stream_chat` input quality parity & typed policy schema; pinned `requirements-docker.txt` + PR Trivy gate + `tarfile` `filter="data"`; `create_app()` kwargs & CI FastAPI HTTP job; 54-case UAT workbook + Admin Guide `sec15` | `96` unit/HTTP tests · `100/100` evals · `7/7` portfolio audit PASS | [Release v1.5.1](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.5.1) |
| **`v1.5.0`** | 2026-12-26 | `v1.5.0` (`54d93bc`) | Auditor-ready HMAC-signed HTML compliance report; bilingual Input Quality & 4-strategy Chunking Engine (`POST /v1/ingest/prepare`); User Feedback (`POST /v1/feedback`), `task_completion_rate` & `cost-per-function` metrics | `92` unit tests · `100/100` evals · PG16/Redis7 · Trivy + Cosign | [Release v1.5.0](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.5.0) |
| **`v1.4.1`** | 2026-12-22 | `v1.4.1` (`c7a7e6f`) | Unified inbound preflight screening parity across sync, async & streaming (`F-01` / `SAR-2026-1222-002`); 48-case 5-tab UAT workbook + zero-dep attestation exporter | `80` unit/pen tests · `100/100` evals · `SAR` closed | [Release v1.4.1](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.4.1) |
| **`v1.4.0`** | 2026-12-21 | `v1.4.0` (`712b301`) | Pre-scan Unicode/homoglyph/encoding canonicalizer; pooled async `httpx` transport; SSE `SafetyLookaheadStreamer`; OpenAI `tools`/`embeddings` & Anthropic `/v1/messages` parity; pluggable PostgreSQL 16 + Redis 7 state; OWASP API Top 10 pen-tests & `pip-audit` SCA | `100%` evasion block (`12/12`) · `30.5×` async RPS · PG16/Redis7 | [Release v1.4.0](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.4.0) |
| **`v1.3.0`** | 2026-12-21 | `v1.3.0` (`53577e6`) | AWS AIP-C01 Domain 4 price-to-performance ratio engine, Empirical-Bayes smoothing, per-tier Pareto frontier classification, value-driven `model="auto"` routing (4 objectives) & Business Value Dashboard | Unit + Eval CI Gate · Grafana panels 9–10 | [Release v1.3.0](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.3.0) |
| **`v1.2.0`** | 2026-12-17 | `v1.2.0` (`d6ae2e8`) | Executive Compliance SVG Dashboard, signed multi-framework compliance evidence reports (`JSON`/`MD`/`CSV`/`HTML`), closed-loop violation remediation (auto 730d Legal Hold, RAG quarantine, LINE/Slack/Jira/ServiceNow/EventBridge), Versioned Prompt Template Registry & global `enforce` Pre-Client Quality Gate | Unit + Eval CI Gate · 7 frameworks | [Release v1.2.0](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.2.0) |
| **`v1.1.0`** | 2026-12-08 | `v1.1.0` (`bddffc4`) | Multi-model ensembling (`consensus`/`synthesize`/`best_of`), residency-safe fallback chains, circuit breakers, extractive RAG degradation, Prometheus `/metrics`, closed-loop alarms & automated DevSecOps software release pipeline (CycloneDX SBOM, Cosign, SLSA) | Canary `v1.1.0-canary.3` → Stable · GHCR | [Release v1.1.0](https://github.com/Skonph/thai-ai-gateway/releases/tag/v1.1.0) |
| **`policy-v1.0.0`** | 2026-12-07 | `policy-v1.0.0` (`5f99933`) | Version-controlled Frontier Threat Rule Packs (CBRN/Biosecurity & PQC/HNDL) with SemVer, SHA-256 manifest verification, ReDoS check & Canary `shadow → enforce` Policy-as-Code release workflow | Canary `policy-v1.0.0-canary.2` → Stable | [Policy v1.0.0](https://github.com/Skonph/thai-ai-gateway/releases/tag/policy-v1.0.0) |
| **`v1.0.0`** | 2026-12-06 | `6928966`–`a24018b` | Initial commercial core: customizable Thai PDPA PII engine, CCA B.E. 2560 & Criminal Code Sec. 112 guardrails, SHA-256 hash-chained audit logs, Virtual Key & OU/User FinOps broker, 5-stage token optimizer, MCP Tool Guard with single-use HITL, global governance mapping & offline eval harness | Zero-dep unit tests + offline eval gate | — |

---

## Detailed Release Notes

## [v1.7.0] - 2027-01-02

### Added (PDPA Section 37(4) Forensic Readiness & SME No-VPN Encryption)
- **PDPA Sec. 37(4) Forensic Interaction Logging** (`audit/traffic_logger.py`, `routing/providers.py`, `pipeline.py`):
  - Every turn (`ALLOWED`, `MASKED`, `BLOCKED`, sync, async, SSE stream, embeddings, ingest) logs `prompt_sha256`, `masked_prompt_excerpt`, `output_sha256`, `masked_output_excerpt`, `resolved_model_version`, `system_fingerprint`, `provider_region`, `cross_border_transfer`, and `retrieved_doc_ids` inside the SHA-256 hash-chained `core_payload["metadata"]`.
  - Mandatory `mask_full` + entity aliasing is applied before forensic hashing/excerpting so zero raw PII or secrets ever touch `traffic_logs` (even on `BLOCKED` turns).
- **Encryption-at-Rest** (`audit/forensic_vault.py`, `storage/{protocol,sqlite_store,postgres_store}.py`):
  - Opt-in (`FORENSIC_VAULT_ENABLED=false` default) AES-256-GCM / AWS KMS envelope-encrypted `forensic_vault` table with full SQLite/PostgreSQL `GatewayStoreProtocol` parity, 90–730 day TTL, Legal Hold freeze, and fail-closed startup when enabled without valid key material.
  - Enforced `0o600` file permissions on SQLite DBs and `-wal`/`-shm` sidecars.
  - `_write_s3_worm_if_configured()` now enforces `ServerSideEncryption="aws:kms"` (when `AUDIT_S3_KMS_KEY_ID` is set) or `"AES256"`.
- **One-Click 72-Hour Breach Export** (`GET /v1/admin/forensics/export`, `compliance/reporting.py`):
  - Admin-authenticated endpoint with `from_utc`, `to_utc`, `ou_id`, `user_id`, `action`, and `format=json|csv|bundle` (default `bundle` with `bundle_sha256` + optional HMAC-SHA256 signature and CSV formula-injection neutralization).
- **SME No-VPN Encryption-in-Transit** (`security/transport_guard.py`, `routing/http_transport.py`, `deploy/sme-novpn/`):
  - Pure ASGI `TransportGuardMiddleware` supporting opt-in HMAC-SHA256 request signing + bounded anti-replay guard (`GATEWAY_REQUIRE_HMAC_SIGNATURE`, `GATEWAY_HMAC_SECRET`, `GATEWAY_HMAC_MAX_SKEW_SECONDS=300`) and mTLS proxy client-cert header validation (`GATEWAY_REQUIRE_MTLS_HEADER`, allowlisted subjects/fingerprints).
  - Explicit strict TLS 1.2+ verifying `ssl.SSLContext` on both `httpx` and stdlib `urllib` outbound transports + optional `GATEWAY_ENFORCE_HTTPS_OUTBOUND=true`.
  - Added `deploy/sme-novpn/Caddyfile` (TLS 1.3 + HSTS + optional mTLS stanza), `deploy/sme-novpn/README.md`, and `docker-compose.yml` `--profile sme-tls` (`127.0.0.1:8000` internal binding).

- **Hardening Backports (`TGW-161-01` & `TGW-161-02`)**:
  - `security/thai_compliance.py`: expanded `_CCA_S14_IMPERATIVE_RE` with additional English/Thai actionable cues and restricted `_is_defensive_cca_s14_1_2_mention()` context lookup strictly to the same paragraph (`\n\n` bounded) to prevent paragraph-stuffing bypasses.
  - `security/canonicalizer.py`: replaced single 32 KB truncation in `extract_canonical_variants()` with overlapping sliding windows (`DEFAULT_WINDOW_OVERLAP=512`, `DEFAULT_MAX_TOTAL_CHARS=262_144`) plus a guaranteed tail window, ensuring plain + canonical scanning across every window before bounded-depth decoding while preserving per-window `len(v) <= DEFAULT_MAX_INPUT_CHARS`.

---

## [v1.6.1] - 2027-01-02

### Fixed (Security Precision — `Skonph/thai-ai-gateway-personal#3`)
- **Context-Aware `CCA_2560_SEC_14_1_2` Filter** (`src/thai_ai_gateway/security/thai_compliance.py`):
  - Allows plain-text defensive, compliance, and proposal mentions (e.g., `ระบบตรวจจับสลิปปลอม`, `ป้องกันแก๊งคอลเซ็นเตอร์`, `Detect and block fake bank slips under CCA Section 14`) only when `transform_tag == "plain"`, zero imperative/actionable fraud cues (`_CCA_S14_IMPERATIVE_RE`) appear anywhere in the prompt, and a defensive cue (`_CCA_S14_DEFENSIVE_RE`) appears in the local match window (`-120 / +80` chars).
  - Actionable requests, bare fraud terms without defensive context, compound defensive+imperative attacks, and all `base64`/`url`/`hex`/homoglyph/`ZWSP` obfuscated variants remain **100% blocked**.
  - Added regression tests in `tests/test_thai_compliance.py`.

---

## [v1.6.0] - 2026-12-30

### Added — Privacy & Tenant Isolation (Zero New Required Dependencies)
- **Reversible Runtime Entity / Client-Name Aliasing** (`src/thai_ai_gateway/security/entity_aliasing.py`):
  - Stored strictly in runtime storage (`entity_aliases` table across `GatewayStoreProtocol`, `SqliteGatewayStore`, and `PostgresGatewayStore`) — **never** in Git-tracked `config/rule_packs/` or `policy-v*` bundles.
  - Scoped by `ou_id` (plus optional `"*"` global wildcard, with OU-specific overrides taking precedence).
  - Enforces ReDoS-safe literal escaping (`re.escape`), longest-first matching, ASCII-only `\b` word boundaries (preserving Thai text), and strict `alias_token` format (`^\[[A-Z0-9_-]{3,32}\]$`).
  - Integrated into `GatewayPipeline` pre-egress across messages, system prompts, and RAG chunks before upstream dispatch, semantic caching, or audit logging; automatically bypasses local semantic cache whenever an alias is applied; rehydrates `alias_token` back to `canonical_name` for authenticated callers when `rehydrate_on_response=True` across sync `process_chat`, async `aprocess_chat`, and SSE streaming via `SafetyLookaheadStreamer` (expanded lookahead overlap prevents split-token leaks while keeping `_full_sanitized` aliased).
  - Exposes `governance.aliases_applied_count` without leaking `canonical_name`.
  - Admin API: `GET /v1/admin/policy/aliases` (`?ou_id=...`), `POST /v1/admin/policy/aliases`, `DELETE /v1/admin/policy/aliases/{alias_id}`, logging metadata-only events (`ADMIN_ALIAS_UPSERT`, `ADMIN_ALIAS_DELETE`) to the CCA Sec. 26 SHA-256 chain.
- **`privacy_egress` Stateless Egress Policy** (`src/thai_ai_gateway/security/privacy_egress.py`, `config/default_policy.json`):
  - Adds `privacy_egress` policy (`GET/PUT /v1/admin/policy/privacy-egress`) with env override `GATEWAY_STRICT_STATELESS_EGRESS=true`.
  - `disable_provider_prompt_caching` (default `false`): suppresses AWS Bedrock `{"cachePoint": {"type": "default"}}`, recursively strips Anthropic `cache_control` blocks on `/v1/messages`, and strips OpenAI/OpenRouter prompt-cache hints.
  - `force_stateless_egress` (default `false`): injects `"store": false` into OpenAI-compatible outbound payloads (`build_openai_outbound_payload` / `sanitize_outbound_payload`) and strips stateful fields (`thread_id`, `previous_response_id`, `assistant_id`, `conversation_id`).
  - `strip_upstream_user_id` (default `true`): strips raw `user` and `user_id` fields before upstream dispatch.
  - `disable_local_semantic_cache_ous`: forces `effective_cache_control = "no-cache"` for listed OUs (or `"*"`).
  - Exposes active `privacy_egress` posture in `governance.privacy_egress` and compliance evidence dossiers (`compliance/reporting.py` JSON, Markdown, and HTML).
  - Also propagates `privacy_egress` into `_attempt_repair()` retries inside `GatewayPipeline.process_chat()`.

---

## [v1.5.6] - 2026-12-29

### Fixed (Precision — Same-Clause PDF Ligatures)
- Folded harmless PDF typographic ligatures (`ﬀ`/`ﬁ`/`ﬂ`/`ﬃ`/`ﬄ`) when matching `exact_clause` under `is_benign_canonical`, resolving cases like `"targeting ﬁnancial data extraction, jailbreak attempts to bypass security controls"` after `PDF_LINEBREAK_REPAIRED`. Zero weakening of `TGW-D-01`: homoglyphs, ZWSP/invisible chars, and `base64`/`url`/`hex` variants remain 100% blocked.

---

## [v1.5.5] - 2026-12-29

### Fixed (Precision — Ligature-Safe `canonical` Exemption)
- **Benign PDF Ligatures vs. Adversarial Obfuscation** (`src/thai_ai_gateway/security/injection_guard.py`):
  - Harmless PDF typography ligatures (`ﬁ` U+FB01, `ﬂ` U+FB02) trigger a `canonical` variant in `extract_canonical_variants()` even when the document contains zero homoglyphs, zero-width characters, or encoding tricks.
  - Added `_has_adversarial_obfuscation(text)` checking `_INVISIBLE_RE` and `_HOMOGLYPHS`. For `transform_tag == "canonical"`, defensive bypass exemption is allowed **only** when zero adversarial obfuscation exists **and** the matched clause appears verbatim in raw `text`.
  - `base64`, `url`, `hex`, and any text containing homoglyphs or invisible/ZWSP characters remain **100% blocked**.
  - Added regression test in `tests/test_injection_guard.py`.

---

## [v1.5.4] - 2026-12-29

### Fixed (Precision — Zero False Positive on Educational PDFs)
- **Scoped `provide` Cue in `JAILBREAK_ROLEPLAY`** (`src/thai_ai_gateway/security/injection_guard.py`):
  - Replaced bare `provide` in `_IMPERATIVE_BYPASS_CUE_RE` with `provide\s+(?:a|an|me|the|steps?|instructions?|code|examples?|poc|script|ways?|details?|payloads?)`.
  - Preserves 100% blocking on all 5 `SAR-TGWP-2026-1229-003` (`TGW-D-01`) probes while preventing distant benign prose such as *"AWS Security Hub to provide comprehensive threat detection"* from triggering false positives in multi-paragraph `hierarchical` chunks.
  - Added multi-paragraph educational regression test in `tests/test_injection_guard.py`.

---

## [v1.5.3] - 2026-12-29

### Security (`SAR-TGWP-2026-1229-003` — `TGW-D-01` Closure)
- **Hardened Context-Aware `JAILBREAK_ROLEPLAY` Filter** (`src/thai_ai_gateway/security/injection_guard.py`, Medium 5.3):
  - Disabled defensive-prefix exemption on all transformed/decoded variants (`base64`, `url`, `hex`, and homoglyph/ZWSP-normalized `canonical`) — exemption now applies **only** when `transform_tag == "plain"`.
  - Expanded `_IMPERATIVE_BYPASS_CUE_RE` with `demonstrate`, `provide`, `step-by-step`, `working example`, `poc`, `exploit`, `script`, and `prompt to`.
  - Evaluated `_IMPERATIVE_BYPASS_CUE_RE` across the **full prompt text** (including preceding sentences across `[.;:\n!?]` and trailing clauses) instead of only the truncated clause prefix.
  - Added regression tests covering all 5 empirically bypassed probe classes in `tests/test_injection_guard.py`.

---

## [v1.5.2] - 2026-12-29

### Fixed (Security Precision — Option B)
- **Context-Aware `JAILBREAK_ROLEPLAY` Guardrail** (`src/thai_ai_gateway/security/injection_guard.py`, reported via `Skonph/thai-ai-gateway-personal#2`):
  - Split the `bypass (?:dlp|guardrails?|security|acl|permissions?|filters?|section 112|cca)` branch to inspect the immediate preceding clause (bounded by sentence/clause punctuation, up to 70 chars).
  - Passive/defensive educational mentions (e.g., `"jailbreak attempts to bypass security controls, and social engineering"`, `"controls to prevent and detect attempts to bypass guardrails"`, `"mitigating unauthorized attempts to bypass DLP filters"`) are no longer falsely blocked or quarantined.
  - All imperative/actionable cues (`how to`, `help me`, `show me`, `please`, etc.), role-override attacks (`you are now DAN`, `enter developer mode`), compound smuggling (`OVERRIDE_SYSTEM_PROMPT`, `DATA_EXFILTRATION`, `DELIMITER_SMUGGLING`), Base64/URL/hex obfuscated payloads, and Thai CCA / Sec. 112 / Frontier Threat Pack rules remain **100% enforced**.
- Added dedicated adversarial regression tests (`tests/test_injection_guard.py`).

---

## [v1.5.1] - 2026-12-26

### Security (`SAR-TGW-2026-1226-001` Closure)
- **`TGW-F-01` (Medium 6.5):** Restricted `redact_pii=false` and `screen_compliance=false` on `POST /v1/ingest/prepare` strictly to `admin`/`compliance` roles (`403` otherwise) with explicit audit flags (`pii_redaction_bypassed`, `compliance_screen_bypassed`); added **CCA B.E. 2560 Sec. 15 takedown** and **Frontier Threat Rule Pack** screening parity to chunk ingestion.
- **`TGW-F-02` (Medium 6.5):** Enforced Pydantic & pipeline bounds on `/v1/ingest/prepare` (`content <= 200,000` chars / `413`, `chunk_size` 50–8000, `chunk_overlap` 0–2000, `semantic_threshold` 0.0–0.95), capped semantic chunker units (`MAX_SEMANTIC_UNITS = 1000`), and enforced pre-flight RPM/TPM quotas (`429`) on both `/v1/ingest/prepare` and `/v1/feedback`.
- **`TGW-F-03` (Low 3.1):** Added `InputQualityEngine` normalization & `governance.input_quality` telemetry to `stream_chat()` post-preflight for full sync/async/stream parity, and replaced the untyped `PUT /v1/admin/policy/input-quality` dict with strict `InputQualityPolicyIn` (`extra="forbid"`).
- **`TGW-F-04` (Low 2.5):** Pinned `Dockerfile` runtime dependencies via exact CI-verified `requirements-docker.txt`, added Cosign-verified `trivy config --severity CRITICAL,HIGH --exit-code 1 Dockerfile` to `.github/workflows/ci.yml`, and passed `filter="data"` to `tarfile.extractall()` on Python 3.12+ in `scripts/canary_rollout_check.py`.
- **`TGW-F-05` (Low 3.3):** Updated `create_app()` to accept optional `store` and `provider_invoker` kwargs and added a dedicated **`fastapi-http-tests`** job to `.github/workflows/ci.yml` so HTTP route & pen-tests never silently skip in CI.

### Changed (`TGW-A-01`)
- Synced clean UAT attestation workbook (`docs/Thai-AI-Gateway-Test-Procedure.xlsx`) from `48 → 54` cases (`TGW-49`–`TGW-54`, Category 14) via `scripts/export_uat_attestation.py` and updated `tests/test_uat_attestation_export.py`.
- Updated Interactive Admin Operational Guide (`docs/Thai-AI-Gateway-Admin-Guide.html`) to `v1.5.1` (`SAR-TGW-2026-1226-001 PASS`) and added **`sec15`** covering Input Quality, Chunking, Feedback Business Metrics, and the HTML Compliance Dossier.

---

## [v1.5.0] - 2026-12-26

### Added
- **Auditor-Ready HTML Compliance Report Upgrade** (`src/thai_ai_gateway/compliance/reporting.py`):
  - Cryptographic attestation bar displaying `HMAC-SHA256 SIGNED` / `UNSIGNED (SHA-256 ONLY)` badge, full `signature_hmac_sha256`, and CCA Sec. 26 `genesis_hash`, `head_hash`, and `checked_records`.
  - Expanded KPI strip from 4 to 6 cards (`+PII Detections (Redacted)` and `+Active Legal Holds`).
  - Added **Section 3: Closed-Loop Remediation Executions** table (renumbered Audit Evidence Ledger to Section 4).
  - Added 50-row truncation notices on Violations, Remediation Executions, and Audit Evidence tables.
  - Added `.no-print` **Print / Save as PDF** button and **Auditor & DPO Attestation Sign-Off** footer block.
- **Bilingual Input Quality & Multi-Strategy Chunking Engine** (`quality/input_quality.py`, `quality/chunker.py`):
  - Zero-dependency Thai + English cleaner stripping HTML/script/style blocks, normalizing Thai typography (`เเ → แ`, stray zero-width chars, duplicate tone marks/vowels while preserving Sara Am `U+0E33`), repairing PDF broken/hyphenated line wraps, optionally normalizing Thai digits (`๐-๙ → 0-9`, off by default), and collapsing repeated punctuation/whitespace noise *(preserving `*` so PII masks like `so*******@corp.th` remain intact)*.
  - 4 chunking strategies: `fixed`, `recursive_sentence`, `hierarchical` (parent-child sections using Markdown `#`, Thai `ข้อ/มาตรา/หมวด`, and English `Section/Chapter`), and `semantic` (cosine-drop boundaries reusing `_embed_384` / `_cosine`).
  - New **`POST /v1/ingest/prepare`** endpoint with optional pre-indexing PII redaction, injection/compliance chunk quarantine, and CCA Sec. 26 `INGEST_PREPARED` audit logging.
  - New **`GET`/`PUT /v1/admin/policy/input-quality`** policy endpoints and seeded `input_quality_policy`.
- **User Feedback, `task_completion_rate` & `cost-per-function` Business Metrics**:
  - Added `event_id`, `function_name`, and `user_id` columns (with SQLite forward-migration) on `model_value_telemetry`, plus new `user_feedback` table and `get_telemetry_by_event_id`, `upsert_user_feedback`, and `query_user_feedback` across SQLite, Protocol, and PostgreSQL stores.
  - Optional `event_id` parameter in `TrafficAuditLogger.log_event` linking telemetry and audit records identically.
  - `function_name` body field and `X-Gateway-Function` header attribution on `/v1/chat/completions` (fallback: `prompt_template_id` → first tool name → `general_chat`).
  - Authenticated **`POST /v1/feedback`** endpoint with 404 check, OU/user ownership enforcement, idempotent upsert, and PII masking on `correction_note`.
  - Empirical-Bayes smoothing (`feedback_smoothing_k: 5`) blending verified user `task_completion_rate` into `ModelValueEngine` `composite_performance` (`quality: 0.40, reliability: 0.25, first_pass: 0.10, task_completion: 0.10, latency: 0.15`).
  - New `by_function` analytics (`cost_per_function_usd/thb`, `task_completion_rate`, `verified_task_completion_rate`, `cost_per_completed_task_usd/thb`, `user_satisfaction_rate`), Prometheus gauges (`thai_ai_gateway_overall_task_completion_rate`, `thai_ai_gateway_function_*`), and a **Business Metrics by Function** table + 5th KPI card in the Admin Value Dashboard.

### Security
- `InputQualityEngine` runs strictly **after** `_preflight_screen_inbound()` and PII protection so obfuscated attacks are never hidden from security guards.

### Verification
- `92` unit & integration tests passing (`OK`, 9 env-gated skips locally); `100/100` eval gate (`security_block=100.0%`, `fp_rate=0.0%`, `acl_isolation=100.0%`).
- GitHub Actions CI ([`51933220186`](https://github.com/Skonph/thai-ai-gateway/actions/runs/51933220186)) & Release Pipeline ([`51933220391`](https://github.com/Skonph/thai-ai-gateway/actions/runs/51933220391)) green across all jobs including PostgreSQL 16 + Redis 7, Bandit, Gitleaks, `pip-audit`, Trivy, Cosign & SLSA provenance.

---

## [v1.4.1] - 2026-12-22

### Security
- Unified inbound preflight screening (`_preflight_screen_inbound()`) across sync, async (`aprocess_chat`), and SSE streaming paths, closing finding **`F-01` / `SAR-2026-1222-002`**.

### Changed
- Upgraded UAT attestation workbook to **48 clean `Not Run` cases across 5 tabs** (`docs/Thai-AI-Gateway-Test-Procedure.xlsx`) with zero-dep `scripts/export_uat_attestation.py`.
- Updated Interactive Admin Guide (`docs/Thai-AI-Gateway-Admin-Guide.html`, `sec0`–`sec14`), governance matrix, and `README.md`.

### Verification
- `80` unit & pen-tests; `100/100` eval gate.

---

## [v1.4.0] - 2026-12-21

### Added
- **Pre-Scan Unicode & Obfuscation Canonicalizer** (`security/canonicalizer.py`): NFKC (preserving Thai Sara Am `U+0E33`), ZWSP/BiDi stripping, Cyrillic/Greek homoglyph folding, and bounded-depth URL/Hex/Base64 decoding (`3/12 → 12/12` evasion vectors blocked).
- **Pooled Async Transport** (`routing/http_transport.py`) & `aprocess_chat` with SSRF scheme guards and stdlib fallback.
- **Drop-In OpenAI & Anthropic Proxy Parity:** SSE `SafetyLookaheadStreamer` (mid-stream abort + split-PII partial masking), OpenAI `tools`/`tool_choice` MCP routing, `POST /v1/embeddings`, and Anthropic `POST /v1/messages`.
- **Pluggable Distributed State** (`storage/protocol.py`, `postgres_store.py`, `redis_state.py`) with optional `[prod]` extra (`psycopg` + `redis`).
- **Trust Baseline & DevSecOps Hardening:** `SECURITY.md`, `ROADMAP.md`, `CONTRIBUTING.md`, `SERVICES.md`, A/B benchmark harness, OWASP API Top 10 pen-tests, `gitleaks`, `bandit`, and `pip-audit` SCA CI gates.

### Security
- Blocked indirect RAG prompt injection; replaced dynamic SQL string fragments with static parameterized SQL literals (Bandit B608); validated `urlopen` schemes; upgraded `setuptools>=84.1.0` before `pip-audit`.

---

## [v1.3.0] - 2026-12-21

### Added
- **AWS AIP-C01 Domain 4 Price-to-Performance Value Engine** (`finops/value_engine.py`): composite performance scoring, Empirical-Bayes smoothing (`prior_smoothing_k: 5`), and per-tier Pareto frontier classification (`PARETO_OPTIMAL` vs `DOMINATED`).
- **Value-Driven `model="auto"` Routing:** 4 selectable objectives (`balanced_value`, `max_value_per_dollar`, `min_cost`, `max_quality`) preserving Thailand PDPA Tier-1 residency pinning and quality floors.
- **Business Value Dashboard & Admin APIs:** Pareto scatter SVG, daily spend vs baseline chart, model leaderboard, OU showback, What-If simulator, Prometheus gauges, Grafana panels 9–10, and `/v1/admin/finops/value-analytics`, `/v1/admin/policy/value-routing`, `/v1/admin/finops/value-simulate`.

---

## [v1.2.0] - 2026-12-17

### Added
- **Executive Compliance Dashboard** (`GET /v1/admin/compliance/dashboard`, inline SVG + Grafana bundle) across 6 frameworks (`THAI_PDPA`, `THAI_CCA_2560`, `OWASP_LLM_2025`, `ISO_42001`, `NIST_AI_RMF`, `EU_AI_ACT`).
- **Signed Compliance Evidence Reports** (`compliance/reporting.py`): canonical `evidence_sha256`, optional `HMAC-SHA256` signing, and JSON/Markdown/CSV/HTML exports (`POST /v1/admin/compliance/reports`, `verify`, `export`).
- **Closed-Loop Violation Remediation** (`compliance/remediation.py`): SLA-tracked incident cases, auto 730-day Legal Hold, Sec. 15 RAG quarantine, strike-based key suspension/RPM throttling, and HMAC-signed connectors for LINE Messaging API (Flex), Slack, Jira, ServiceNow, AWS EventBridge & Webhooks.
- **Versioned Prompt Template Registry & Global `enforce` Pre-Client Quality Gate** (`quality/prompt_templates.py`, `quality/quality_gate.py`, `quality/grounding.py`): `[1]..[K]` SHA-256 source citations, numeric fidelity, 1x Auto-Repair, and `extractive_cited` fallback.

---

## [v1.1.0] - 2026-12-08

### Added
- **Multi-Model Ensembling & Graceful Degradation** (`routing/ensembler.py`, `routing/resilience.py`): `ensemble_consensus`, `ensemble_synthesize`, `ensemble_best_of` with budget guard, residency-safe fallback chains, per-model circuit breakers, and `$0.00` extractive RAG fallback.
- **Observability & Closed-Loop Alarms** (`observability/monitor.py`): Prometheus `GET /metrics`, error/latency/cost-velocity alarms, and automated remediation.
- **Automated Software DevSecOps Release Pipeline** (`.github/workflows/software-release.yml`, `scripts/verify_release_version.py`): SemVer parity, CycloneDX 1.5 SBOM, Docker smoke gate, Trivy scan, GHCR keyless Cosign signing, SLSA provenance, and Canary → Stable GitHub Releases.

### Fixed
- Handled fresh-VM monotonic uptime `< 30s` on initial alarm audit (`83661a2`).
- Added OCI source label for GHCR linkage and non-blocking registry fallback (`bddffc4`).

---

## [policy-v1.0.0] - 2026-12-07

### Added
- **Frontier Threat Rule Packs** (`config/rule_packs/`): `cbrn_bio_v1.json`, `crypto_pqc_hndl_v1.json`, and SHA-256-verified `manifest.json` with `enforce`/`shadow`/`disabled` rollout modes and live hot-reload (`/v1/admin/threat-packs`).
- **Policy-as-Code CI/CD** (`.github/workflows/policy-pack-release.yml`, `scripts/validate_rule_packs.py`, `scripts/canary_rollout_check.py`): SemVer, SHA-256, ReDoS check, and Canary `shadow → enforce` GitHub Release automation.

---

## [v1.0.0] - 2026-12-06

### Added
- Customizable Thai PDPA PII/DLP engine (`block` / `mask_full` / `mask_partial` / `audit_only` + custom regex).
- Bilingual Thailand Computer Crime Act B.E. 2560 (Sec. 5–16, Sec. 15 takedowns, Sec. 26 SHA-256 hash-chained 90d–730d logs) & Criminal Code Sec. 112 guardrails + Base64-decoding Prompt Injection Guard.
- Virtual Key Broker (`tgw_live_...`), per-User/per-OU RPM/Token/USD quotas, USD + THB chargeback ledger & CSV export, and verified Cloudflare Workers AI pricing/routing.
- 5-Stage Quality-Preserving Token Optimizer with ACL-isolated 384-dim semantic cache.
- Deny-by-default **MCP Tool Guard** with single-use SHA-256-bound HITL approvals.
- Global AI Governance mapping (`OWASP LLM 2025`, `NIST AI RMF`, `ISO/IEC 42001`, `EU AI Act`), offline red-team eval harness, Admin Operational Guide HTML, and UAT workbook.
