# Security Policy

## Supported Versions

Active security patches, guardrail updates, and evaluation harness improvements target the `main` branch (`1.x` releases).

| Version / Branch | Supported |
| --- | --- |
| `main` (`1.x`) | Yes |
| Earlier snapshots | No — upgrade to latest `main` |

## Reporting a Vulnerability

We welcome responsible security bug reports, vulnerability disclosures, and defensive hardening suggestions.

**Please do not open a public GitHub Issue for an unpatched security vulnerability.** Instead, report privately via one of the following channels:

1. **GitHub Private Security Advisory (Recommended):**
   [`https://github.com/Skonph/thai-ai-gateway/security/advisories/new`](https://github.com/Skonph/thai-ai-gateway/security/advisories/new)
2. **Email:** `skonph@gmail.com`

Please include:
- A clear description of the vulnerability and potential security impact (e.g., PII bypass, prompt/indirect injection bypass, MCP authorization/HITL bypass, audit chain break, or FinOps quota bypass).
- Affected module, policy key, or endpoint (`/v1/chat/completions`, `/v1/mcp/authorize`, `/v1/mcp/tools/call`, `/v1/admin/*`).
- Minimal reproduction steps, sanitized proof-of-concept payload, or suggested patch.

**Response Target:** We aim to acknowledge responsible reports within **48 hours**, validate severity, and target a coordinated fix for critical issues within **7 days** before public disclosure.

## Scope & Safe-Harbor Transparency

This repository operates a **community Coordinated Vulnerability Disclosure (CVD)** program. To set transparent expectations for enterprise reviewers:
- There is **no formal third-party external penetration test or cash bug bounty program yet**; disclosures are handled directly by the maintainers under Apache-2.0 open-core governance.
- Good-faith security research against your own local/test deployments of `thai-ai-gateway` (without impacting third-party systems or user data) is welcomed and considered authorized for disclosure to the channels above.
- **In scope:** PII/PDPA detection & masking bypasses, Unicode/obfuscation evasion, prompt or indirect RAG injection bypasses, CCA B.E. 2560 / Criminal Code Sec. 112 / Frontier Threat Pack bypasses, MCP RBAC/HITL bypasses, FinOps quota bypasses, and CCA Sec. 26 SHA-256 audit-chain tampering.

## Security Pull Requests & Hardening Contributions

Security-focused Pull Requests are warmly welcomed—especially improvements to:
- Thai PDPA & credential detectors (`src/thai_ai_gateway/security/pii_engine.py`)
- Thailand CCA B.E. 2560 / Criminal Code Sec. 112 / obfuscation rules (`src/thai_ai_gateway/security/injection_guard.py`, `src/thai_ai_gateway/security/thai_compliance.py`)
- MCP authorization, RBAC, and HITL controls (`src/thai_ai_gateway/security/mcp_guard.py`)
- Adversarial test vectors in the offline red-team suite (`evals/datasets.py`)

Before opening a PR, please ensure the zero-dependency checks pass cleanly:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 evals/run_evals.py --output-dir evals/reports
```

## Production Deployment Security Checklist

Before deploying `thai-ai-gateway` outside local development:
- Replace default credentials (`ADMIN_API_KEY`) via secrets management (AWS Secrets Manager / Kubernetes Secrets).
- Ensure `GATEWAY_ALLOW_MCP_SIMULATION=false` so callers cannot inject `simulated_output` overrides.
- Keep `mcp_policy.trust_caller_role_headers: false` so untrusted headers cannot elevate MCP RBAC roles.
- Terminate TLS/HTTPS cleanly behind an ALB, API Gateway, or Ingress controller, and enable S3 Object Lock (WORM) via `AUDIT_S3_BUCKET` for immutable CCA B.E. 2560 Section 26 retention.
