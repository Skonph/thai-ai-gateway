# SME No-VPN Public-Internet Deployment (`--profile sme-tls`)

Run `thai-ai-gateway` safely over the public internet without a site-to-site VPN using:
1. **TLS 1.3 + HSTS** via Caddy (`deploy/sme-novpn/Caddyfile`).
2. **AES-256-GCM Encrypted Forensic Vault** (`FORENSIC_VAULT_ENABLED=true`).
3. **HMAC-SHA256 Request Signing + Anti-Replay (≤ 300s, max body `GATEWAY_HMAC_MAX_BODY_BYTES=5242880`)** (`GATEWAY_REQUIRE_HMAC_SIGNATURE=true`).
   Canonical string signs `f"{timestamp}.{METHOD}.{path_with_optional_query}.{body_sha256}"` (includes `?query_string` when present).
4. **Optional mTLS Client Certificates** (commented block in `Caddyfile` + `GATEWAY_REQUIRE_MTLS_HEADER=true`).

## Quick Start

```bash
export GATEWAY_DOMAIN=gateway.yourdomain.com
export ADMIN_API_KEY="$(openssl rand -hex 24)"
export FORENSIC_VAULT_ENABLED=true
export FORENSIC_MASTER_KEY="$(openssl rand -base64 32)"
export GATEWAY_REQUIRE_HMAC_SIGNATURE=true
export GATEWAY_HMAC_SECRET="$(openssl rand -hex 32)"
export GATEWAY_ENFORCE_HTTPS_OUTBOUND=true

docker compose --profile sme-tls up -d --build
```

## Client HMAC Signing Example (Python stdlib)

```python
import hashlib, hmac, json, time, urllib.request

secret = "YOUR_GATEWAY_HMAC_SECRET"
url = "https://gateway.yourdomain.com/v1/chat/completions"
path = "/v1/chat/completions"
body = json.dumps({"model": "auto", "messages": [{"role": "user", "content": "Hello"}]}).encode("utf-8")
ts = str(int(time.time()))
body_sha = hashlib.sha256(body).hexdigest()
sig = "sha256=" + hmac.new(
    secret.encode("utf-8"),
    f"{ts}.POST.{path}.{body_sha}".encode("utf-8"),
    hashlib.sha256,
).hexdigest()

req = urllib.request.Request(
    url,
    data=body,
    method="POST",
    headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer YOUR_VIRTUAL_KEY",
        "X-TrustFlow-Timestamp": ts,
        "X-TrustFlow-Signature": sig,
    },
)
with urllib.request.urlopen(req, timeout=30) as resp:
    print(resp.read().decode("utf-8"))
```

## PDPA Section 37(4) 72-Hour Breach Export

```bash
curl -sS -H "X-Admin-Key: $ADMIN_API_KEY" \
  "https://gateway.yourdomain.com/v1/admin/forensics/export?format=bundle" \
  -o pdpa-sec37-4-bundle.json
```
