"""
Inbound Transport Security Middleware for SME No-VPN Public-Internet Deployments.

Pure ASGI middleware (zero buffering impact on SSE StreamingResponse) providing
two opt-in hardening layers:
  1. HMAC-SHA256 Request Signing + Anti-Replay (`GATEWAY_REQUIRE_HMAC_SIGNATURE=true`):
     - Headers: `X-TrustFlow-Timestamp` (Unix epoch sec), `X-TrustFlow-Signature` (`sha256=<hex>`)
     - Canonical string: `f"{timestamp}.{METHOD}.{path_with_optional_query}.{body_sha256}"`
     - Bounds pre-auth body buffering via `GATEWAY_HMAC_MAX_BODY_BYTES` (default 5 MiB; HTTP 413).
     - Rejects stale timestamps (> `GATEWAY_HMAC_MAX_SKEW_SECONDS`, default 300s),
       tampered signatures/query strings/bodies, and replayed `(timestamp, signature)` pairs.
     - Fail-closed at startup if enabled without `GATEWAY_HMAC_SECRET`.
  2. mTLS Reverse-Proxy Client-Certificate Header Validation (`GATEWAY_REQUIRE_MTLS_HEADER=true`):
     - Requires `X-Client-Cert-Verified: SUCCESS` (case-insensitive)
     - Optionally enforces `GATEWAY_MTLS_ALLOWED_SUBJECTS` / `GATEWAY_MTLS_ALLOWED_FINGERPRINTS`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from typing import Any, Awaitable, Callable, Dict, Optional, Set, Tuple

ASGIApp = Callable[[Dict[str, Any], Callable[[], Awaitable[Dict[str, Any]]], Callable[[Dict[str, Any]], Awaitable[None]]], Awaitable[None]]

_EXEMPT_PATHS = frozenset({"/health", "/ready"})
_MAX_REPLAY_ENTRIES = 20_000
_DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024


def compute_request_hmac_signature(
    *,
    secret: str,
    timestamp: str | int,
    method: str,
    path: str,
    body: bytes,
    query_string: str = "",
) -> str:
    """Compute canonical `X-TrustFlow-Signature` header value (`sha256=<hex>`)."""
    body_sha = hashlib.sha256(body or b"").hexdigest()
    target = f"{path}?{query_string}" if query_string else path
    canonical = f"{timestamp}.{method.upper()}.{target}.{body_sha}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _parse_csv_allowlist(raw: str) -> Set[str]:
    return {item.strip().lower() for item in (raw or "").split(",") if item.strip()}


def _headers_dict(scope: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in scope.get("headers") or []:
        out[k.decode("latin-1").lower()] = v.decode("latin-1")
    return out


async def _send_json_error(
    send: Callable[[Dict[str, Any]], Awaitable[None]],
    status_code: int,
    detail: str,
) -> None:
    payload = json.dumps({"detail": detail}, ensure_ascii=False).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(payload)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload})


class TransportGuardMiddleware:
    """Pure ASGI HMAC anti-replay & mTLS client-certificate header guard."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        require_hmac: Optional[bool] = None,
        hmac_secret: Optional[str] = None,
        max_skew_seconds: Optional[int] = None,
        max_body_bytes: Optional[int] = None,
        require_mtls_header: Optional[bool] = None,
        allowed_subjects: Optional[str] = None,
        allowed_fingerprints: Optional[str] = None,
    ):
        self.app = app
        env_hmac = os.getenv("GATEWAY_REQUIRE_HMAC_SIGNATURE", "false").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        self.require_hmac = env_hmac if require_hmac is None else bool(require_hmac)
        self.hmac_secret = (
            os.getenv("GATEWAY_HMAC_SECRET", "").strip()
            if hmac_secret is None
            else str(hmac_secret).strip()
        )
        self.max_skew_seconds = max(
            1,
            int(
                os.getenv("GATEWAY_HMAC_MAX_SKEW_SECONDS", "300")
                if max_skew_seconds is None
                else max_skew_seconds
            ),
        )
        self.max_body_bytes = max(
            1024,
            int(
                os.getenv("GATEWAY_HMAC_MAX_BODY_BYTES", str(_DEFAULT_MAX_BODY_BYTES))
                if max_body_bytes is None
                else max_body_bytes
            ),
        )
        if self.require_hmac and not self.hmac_secret:
            raise RuntimeError(
                "GATEWAY_REQUIRE_HMAC_SIGNATURE=true requires a non-empty GATEWAY_HMAC_SECRET"
            )

        env_mtls = os.getenv("GATEWAY_REQUIRE_MTLS_HEADER", "false").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        self.require_mtls_header = env_mtls if require_mtls_header is None else bool(require_mtls_header)
        self.allowed_subjects = _parse_csv_allowlist(
            os.getenv("GATEWAY_MTLS_ALLOWED_SUBJECTS", "")
            if allowed_subjects is None
            else allowed_subjects
        )
        self.allowed_fingerprints = _parse_csv_allowlist(
            os.getenv("GATEWAY_MTLS_ALLOWED_FINGERPRINTS", "")
            if allowed_fingerprints is None
            else allowed_fingerprints
        )
        self._replay_lock = threading.Lock()
        self._seen_signatures: Dict[Tuple[str, str], float] = {}

    def _check_and_record_replay(self, ts_str: str, sig: str, now_ts: float) -> bool:
        """Return True if signature is fresh (not replayed), False if duplicate."""
        cutoff = now_ts - float(self.max_skew_seconds)
        key = (ts_str, sig)
        with self._replay_lock:
            # Prune expired entries first
            expired = [k for k, seen_at in self._seen_signatures.items() if seen_at < cutoff]
            for k in expired:
                self._seen_signatures.pop(k, None)
            if key in self._seen_signatures:
                return False
            # Hard bound memory under flood
            if len(self._seen_signatures) >= _MAX_REPLAY_ENTRIES:
                oldest_key = min(self._seen_signatures, key=lambda k: self._seen_signatures[k])
                self._seen_signatures.pop(oldest_key, None)
            self._seen_signatures[key] = now_ts
            return True

    async def __call__(
        self,
        scope: Dict[str, Any],
        receive: Callable[[], Awaitable[Dict[str, Any]]],
        send: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http" or (not self.require_hmac and not self.require_mtls_header):
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")
        method = str(scope.get("method") or "GET").upper()
        if path in _EXEMPT_PATHS or (path == "/" and method == "GET"):
            await self.app(scope, receive, send)
            return

        headers = _headers_dict(scope)

        # 1. Optional mTLS client-certificate header check
        if self.require_mtls_header:
            verified = headers.get("x-client-cert-verified", "").strip().lower()
            if verified != "success":
                await _send_json_error(send, 403, "mTLS client certificate verification required")
                return
            if self.allowed_subjects:
                subj = headers.get("x-client-cert-subject", "").strip().lower()
                if not subj or subj not in self.allowed_subjects:
                    await _send_json_error(send, 403, "mTLS client certificate subject not allowed")
                    return
            if self.allowed_fingerprints:
                fp = headers.get("x-client-cert-fingerprint", "").strip().lower()
                if not fp or fp not in self.allowed_fingerprints:
                    await _send_json_error(send, 403, "mTLS client certificate fingerprint not allowed")
                    return

        # 2. Optional HMAC-SHA256 request signing + anti-replay guard
        if self.require_hmac:
            ts_str = headers.get("x-trustflow-timestamp", "").strip()
            sig = headers.get("x-trustflow-signature", "").strip()
            if not ts_str or not sig:
                await _send_json_error(
                    send,
                    401,
                    "Missing X-TrustFlow-Timestamp or X-TrustFlow-Signature header",
                )
                return
            try:
                ts_val = int(ts_str)
            except ValueError:
                await _send_json_error(send, 401, "Invalid X-TrustFlow-Timestamp header")
                return

            now_ts = time.time()
            if abs(now_ts - float(ts_val)) > float(self.max_skew_seconds):
                await _send_json_error(send, 401, "Request timestamp outside allowed replay window")
                return

            # Enforce bounded pre-auth body size (TGW-170-01) before buffering
            raw_cl = headers.get("content-length", "").strip()
            if raw_cl:
                try:
                    cl_val = int(raw_cl)
                except ValueError:
                    await _send_json_error(send, 400, "Invalid Content-Length header")
                    return
                if cl_val < 0:
                    await _send_json_error(send, 400, "Invalid Content-Length header")
                    return
                if cl_val > self.max_body_bytes:
                    await _send_json_error(send, 413, "Request body exceeds GATEWAY_HMAC_MAX_BODY_BYTES")
                    return

            # Read request body once with strict byte cap and replay verbatim downstream
            body_chunks = []
            total_bytes = 0
            while True:
                msg = await receive()
                chunk = msg.get("body", b"")
                total_bytes += len(chunk)
                if total_bytes > self.max_body_bytes:
                    await _send_json_error(send, 413, "Request body exceeds GATEWAY_HMAC_MAX_BODY_BYTES")
                    return
                body_chunks.append(chunk)
                if not msg.get("more_body", False):
                    break
            body_bytes = b"".join(body_chunks)

            query_string = (scope.get("query_string") or b"").decode("latin-1")
            expected = compute_request_hmac_signature(
                secret=self.hmac_secret,
                timestamp=ts_str,
                method=method,
                path=path,
                body=body_bytes,
                query_string=query_string,
            )
            if not hmac.compare_digest(sig, expected):
                await _send_json_error(send, 401, "Invalid X-TrustFlow-Signature")
                return

            if not self._check_and_record_replay(ts_str, sig, now_ts):
                await _send_json_error(send, 401, "Replayed request signature")
                return

            sent_body = False

            async def _replay_receive() -> Dict[str, Any]:
                nonlocal sent_body
                if not sent_body:
                    sent_body = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                return {"type": "http.disconnect"}

            await self.app(scope, _replay_receive, send)
            return

        await self.app(scope, receive, send)
