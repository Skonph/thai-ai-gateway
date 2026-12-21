# Roadmap (`thai-ai-gateway`)

This roadmap aligns engineering investment with real enterprise security, compliance, and reliability requirements using our **"No Ship Without A/B Grounding"** principle: every feature branch must beat its incumbent baseline on measured accuracy, throughput, cost, or risk metrics before promotion.

---

## Horizon 1 — Reliability, Drop-In Parity & Trust Baseline *(Active)*

### Sprint 1 — Trust Baseline, DevSecOps CI & A/B Harness
- [x] `SECURITY.md` CVD policy with transparent safe-harbor note
- [x] `ROADMAP.md`, `CONTRIBUTING.md`, `SERVICES.md` commercial entry points
- [x] CI & Release supply-chain gates: `gitleaks` secret scan, `bandit` Python SAST, `trivy v0.69.3` Cosign-verified container CVE gate, **Sigstore Cosign** keyless GHCR signing, and **SLSA Build Provenance**
- [x] Reproducible `benchmarks/` suite (`ab_decision_grounding.py`, `k6_load_test.js`, `promptfooconfig.yaml`)
- [x] Dynamic eval-count provenance in GitHub Release notes (no stale hardcoded counts)

### Sprint 2 — `thai-ai-gateway v1.4.0` Production Core
- [x] Pre-scan **Unicode canonicalizer** (`NFKC` + Thai Sara Am `U+0E33`, invisible/ZWSP stripping, Cyrillic/Greek homoglyph folding, bounded-depth URL/Hex/Base64 decode) closing live regex evasion gaps (`25% -> 100%` on A/B benchmark)
- [x] Pooled async **`httpx.AsyncClient`** provider transport with stdlib zero-dep fallback (`30.5×` simulated concurrency lift)
- [x] **Drop-in SDK parity:** SSE `stream: true` with sliding safety lookahead buffer, OpenAI `tools`/`tool_choice` passthrough via `McpToolGuard`, `POST /v1/embeddings`, and Anthropic `POST /v1/messages`
- [x] **Pluggable distributed state:** `GatewayStoreProtocol`, `RateLimiterProtocol`, and `SemanticCacheProtocol` with optional `pip install 'thai-ai-gateway[prod]'` (`psycopg` + `redis`) verified via dual CI matrix (`sqlite` zero-dep + live `postgres:16` / `redis:7`)
- [x] Offline eval suite expanded **`68 → 100` cases** (`100/100 PASS`)

### Sprints 3–4 — Cross-Repo Unification
- [ ] Upgrade `Skonph/social-commerce-ai-agent` to `thai-ai-gateway:1.4.0`
- [ ] Unify `Skonph/enterprise-ai-chatbot-aws-thailand` onto canonical `ghcr.io/skonph/thai-ai-gateway:1.4.0` (deprecate duplicated legacy `app/ai-gateway/`)

---

## Horizon 2 — Enterprise Parity & Hybrid AI Defense *(Stage-Gated)*

> Triggered by real enterprise pilot pull (`>= 2` paid Track 1 engagements).

- **Hybrid 2-Stage Semantic Guardrails (`v1.5.0`, optional `[ml]` extra):**
  - Stage 1 (`< 5ms`, always on, zero-dep): deterministic regex + checksums + canonicalization + statutory rule packs
  - Stage 2 (`< 25ms` p95): lightweight ONNX DeBERTa prompt/indirect-RAG injection classifier + Thai NER (WangchanBERTa / XLM-R)
- **Shadow A/B Canary Model Evaluator:** Route `1–5%` shadow copies to candidate models through `QualityGate` + `ModelValueEngine` for automated Pareto promotion recommendations
- **Enterprise Identity & Scoped RBAC:** Microsoft Entra ID / Okta OIDC + JWKS (`AUTH_MODE=oidc|api_key`) with `SuperAdmin`, `SecurityAuditor`, `FinOpsViewer`, and `PolicyApprover` roles
- **Native OpenTelemetry GenAI Exporter:** OTLP gRPC/HTTP with `gen_ai.*` semantic conventions for AWS ADOT, Datadog, Grafana Tempo, and Langfuse

---

## Horizon 3 — Regional Moat & Category Leadership *(Stage-Gated)*

> Triggered by high-RPS banking/telecom demand (`> 1,000 RPS`) or AWS EDP procurement.

- **ASEAN Sovereign AI Compliance Packs:** Cryptographically signed rule packs for BOT/OIC/SEC AI Governance, Singapore PDPA + IMDA Agentic AI, Malaysia PDPA, Indonesia UU PDP, and Vietnam Decree 13
- **Transparent MCP & A2A Reverse Proxy (`v2.0`):** Streamable-HTTP & STDIO MCP proxy + Agent-to-Agent policy enforcement with zero agent code changes
- **High-Throughput Core & Cloud-Native Packaging:** Optional Rust/PyO3 hot-path scanner or Envoy `ext_proc` gRPC filter, official Helm Chart, Terraform Registry modules, and AWS Marketplace listing
- **Open Thai & SEA AI Safety Benchmark (`thai-ai-safety-bench`):** Reproducible bilingual safety benchmark across PDPA, CCA 2560, homoglyph/code-switch jailbreaks, indirect RAG injection, and MCP tool abuse
