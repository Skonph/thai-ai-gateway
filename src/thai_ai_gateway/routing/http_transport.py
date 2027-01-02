"""
Pooled Sync/Async HTTP JSON Transport with Zero-Dependency Stdlib Fallback.

- Uses pooled `httpx.Client` / `httpx.AsyncClient` when `httpx` is installed
  (keep-alive connection pooling, strict connect/read timeouts, bounded jittered retries
  on HTTP 429/502/503/504).
- Falls back cleanly to `urllib.request.urlopen` (`https://`/`http://` scheme-validated)
  in zero-dependency environments so core tests & CI run without external packages.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import random
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
from typing import Any, Dict, Optional

try:
    import httpx  # type: ignore

    HAS_HTTPX = True
except ImportError:
    httpx = None  # type: ignore
    HAS_HTTPX = False

_RETRYABLE_STATUS_CODES = {429, 502, 503, 504}
_SYNC_CLIENT_LOCK = threading.Lock()
_SYNC_CLIENT: Any = None
_ASYNC_CLIENTS_LOCK = threading.Lock()
_ASYNC_CLIENTS: "weakref.WeakKeyDictionary[Any, Any]" = weakref.WeakKeyDictionary()


def create_strict_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS 1.2+ verifying SSLContext (CERT_REQUIRED, check_hostname=True)."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_STRICT_SSL_CONTEXT = create_strict_ssl_context()


def _is_loopback_host(host: str) -> bool:
    norm = (host or "").strip().lower()
    if norm == "localhost":
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def validate_http_url(url: str, *, allow_private_ips: bool = True) -> str:
    """Reject non-HTTP(S) URL schemes and cloud link-local metadata endpoints (SSRF defense)."""
    cleaned = (url or "").strip()
    if not cleaned.startswith(("https://", "http://")):
        raise ValueError(f"Unsupported URL scheme for outbound HTTP request: {cleaned[:40]!r}")
    parsed = urllib.parse.urlsplit(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Outbound HTTP URL must include a valid hostname")
    enforce_https = os.getenv("GATEWAY_ENFORCE_HTTPS_OUTBOUND", "false").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if enforce_https and parsed.scheme == "http" and not _is_loopback_host(host):
        raise ValueError(f"Plaintext HTTP outbound blocked by GATEWAY_ENFORCE_HTTPS_OUTBOUND: {host!r}")
    if host in ("metadata.google.internal", "169.254.169.254"):
        raise ValueError(f"Blocked cloud metadata endpoint: {host!r}")
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_link_local or ip_obj.is_multicast:
            raise ValueError(f"Blocked link-local/multicast outbound IP: {host!r}")
        if not allow_private_ips and (ip_obj.is_private or ip_obj.is_loopback):
            raise ValueError(f"Blocked private/loopback outbound IP: {host!r}")
    except ValueError as exc:
        if "Blocked " in str(exc):
            raise
    return cleaned


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirect blocked by SSRF policy", headers, fp)


def _get_sync_httpx_client() -> Any:
    global _SYNC_CLIENT
    if _SYNC_CLIENT is None:
        with _SYNC_CLIENT_LOCK:
            if _SYNC_CLIENT is None:
                _SYNC_CLIENT = httpx.Client(
                    limits=httpx.Limits(max_connections=100, max_keepalive_connections=32),
                    timeout=httpx.Timeout(connect=5.0, read=30.0, write=10.0, pool=5.0),
                    follow_redirects=False,
                    verify=_STRICT_SSL_CONTEXT,
                )
    return _SYNC_CLIENT


def _get_async_httpx_client() -> Any:
    loop = asyncio.get_running_loop()
    with _ASYNC_CLIENTS_LOCK:
        client = _ASYNC_CLIENTS.get(loop)
        if client is None or getattr(client, "is_closed", False):
            client = httpx.AsyncClient(
                limits=httpx.Limits(max_connections=200, max_keepalive_connections=64),
                timeout=httpx.Timeout(connect=5.0, read=30.0, write=10.0, pool=5.0),
                follow_redirects=False,
                verify=_STRICT_SSL_CONTEXT,
            )
            _ASYNC_CLIENTS[loop] = client
        return client


def _jitter_backoff_s(attempt: int) -> float:
    base = min(0.1 * (2 ** attempt), 1.5)
    return base + random.uniform(0.0, 0.05)  # nosec B311


def post_json_sync(
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    *,
    timeout_s: float = 30.0,
    max_retries: int = 2,
) -> Dict[str, Any]:
    target = validate_http_url(url)
    hdrs = {"Content-Type": "application/json", **(headers or {})}
    last_exc: Optional[Exception] = None

    for attempt in range(max_retries + 1):
        try:
            if HAS_HTTPX:
                client = _get_sync_httpx_client()
                resp = client.post(target, json=payload, headers=hdrs, timeout=timeout_s)
                if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    time.sleep(_jitter_backoff_s(attempt))
                    continue
                resp.raise_for_status()
                return dict(resp.json())

            req = urllib.request.Request(
                target,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers=hdrs,
                method="POST",
            )
            opener = urllib.request.build_opener(
                _NoRedirectHandler(),
                urllib.request.HTTPSHandler(context=_STRICT_SSL_CONTEXT),
            )
            with opener.open(req, timeout=timeout_s) as resp:  # nosec B310
                return dict(json.loads(resp.read().decode("utf-8")))
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                time.sleep(_jitter_backoff_s(attempt))
                continue
            raise
        except Exception as exc:
            if HAS_HTTPX and httpx is not None and isinstance(exc, httpx.HTTPStatusError):
                if exc.response.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    time.sleep(_jitter_backoff_s(attempt))
                    continue
                raise
            last_exc = exc
            if attempt < max_retries and isinstance(exc, (OSError, TimeoutError, urllib.error.URLError)):
                time.sleep(_jitter_backoff_s(attempt))
                continue
            raise

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("HTTP POST failed without exception")


async def post_json_async(
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    *,
    timeout_s: float = 30.0,
    max_retries: int = 2,
) -> Dict[str, Any]:
    target = validate_http_url(url)
    if not HAS_HTTPX:
        return await asyncio.to_thread(
            post_json_sync,
            target,
            payload,
            headers,
            timeout_s=timeout_s,
            max_retries=max_retries,
        )

    hdrs = {"Content-Type": "application/json", **(headers or {})}
    last_exc: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            client = _get_async_httpx_client()
            resp = await client.post(target, json=payload, headers=hdrs, timeout=timeout_s)
            if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                await asyncio.sleep(_jitter_backoff_s(attempt))
                continue
            resp.raise_for_status()
            return dict(resp.json())
        except Exception as exc:
            if HAS_HTTPX and httpx is not None and isinstance(exc, httpx.HTTPStatusError):
                if exc.response.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    await asyncio.sleep(_jitter_backoff_s(attempt))
                    continue
                raise
            last_exc = exc
            if attempt < max_retries and isinstance(exc, (OSError, TimeoutError)):
                await asyncio.sleep(_jitter_backoff_s(attempt))
                continue
            raise

    if last_exc is not None:
        raise last_exc
    raise RuntimeError("Async HTTP POST failed without exception")
