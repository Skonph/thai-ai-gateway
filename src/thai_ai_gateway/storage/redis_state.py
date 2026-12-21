"""
Redis-Backed Distributed Rate Limiter & ACL-Scoped Semantic Cache.

Uses lazy `redis` import (optional extra: `pip install thai-ai-gateway[prod]`) so
zero-dependency single-node mode keeps working with in-memory defaults.
- `RedisSlidingWindowRateLimiter`: atomic Lua sorted-set sliding window ensuring
  0% RPM drift across multi-replica K8s HPA / ECS pods.
- `RedisAclSemanticCache`: exact + 384-dim cosine similarity cache isolated per
  `(ou_id, acl_hash, model_key)` with TTL expiration.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from ..optimizer.token_optimizer import AclSemanticCache, _cosine, _embed_384
from ..security.rate_limiter import SlidingWindowRateLimiter

try:
    import redis  # type: ignore

    HAS_REDIS = True
except ImportError:
    redis = None  # type: ignore
    HAS_REDIS = False

# Atomic sliding-window check-and-consume Lua script for zero multi-replica RPM drift
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

local cutoff = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
  return {0, count}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return {1, count + 1}
"""


class RedisSlidingWindowRateLimiter:
    """Atomic multi-replica sliding-window RPM limiter backed by Redis sorted sets."""

    def __init__(
        self,
        redis_url: Optional[str] = None,
        window_seconds: int = 60,
        client: Any = None,
        key_prefix: str = "tgw:rl:",
    ):
        self.window_seconds = window_seconds
        self.key_prefix = key_prefix
        if client is not None:
            self._client = client
        else:
            if not HAS_REDIS:
                raise RuntimeError(
                    "redis package is required for RedisSlidingWindowRateLimiter. "
                    "Install with: pip install 'thai-ai-gateway[prod]'"
                )
            url = (redis_url or os.getenv("GATEWAY_REDIS_URL", "")).strip()
            if not url:
                raise ValueError("redis_url or GATEWAY_REDIS_URL is required")
            self._client = redis.Redis.from_url(
                url, decode_responses=True, socket_timeout=2.0, socket_connect_timeout=2.0
            )
        self._script = None
        if hasattr(self._client, "register_script"):
            self._script = self._client.register_script(_SLIDING_WINDOW_LUA)

    def check_and_consume(self, key: str, limit: int) -> Tuple[bool, int]:
        if limit <= 0:
            return False, 0
        now_ms = int(time.time() * 1000)
        window_ms = self.window_seconds * 1000
        redis_key = f"{self.key_prefix}{key}"
        member = f"{now_ms}:{uuid.uuid4().hex[:10]}"

        if self._script is not None:
            res = self._script(keys=[redis_key], args=[now_ms, window_ms, int(limit), member])
            return bool(int(res[0]) == 1), int(res[1])

        # Fallback path for minimal in-process mock Redis clients without Lua support
        cutoff = now_ms - window_ms
        self._client.zremrangebyscore(redis_key, "-inf", cutoff)
        count = int(self._client.zcard(redis_key))
        if count >= limit:
            return False, count
        self._client.zadd(redis_key, {member: now_ms})
        if hasattr(self._client, "pexpire"):
            self._client.pexpire(redis_key, window_ms + 1000)
        return True, count + 1


class RedisAclSemanticCache:
    """Shared cross-replica ACL-scoped exact + 384-dim cosine semantic cache on Redis."""

    def __init__(
        self,
        redis_url: Optional[str] = None,
        max_entries: int = 200,
        client: Any = None,
        key_prefix: str = "tgw:semcache:",
    ):
        self.max_entries = max_entries
        self.key_prefix = key_prefix
        if client is not None:
            self._client = client
        else:
            if not HAS_REDIS:
                raise RuntimeError(
                    "redis package is required for RedisAclSemanticCache. "
                    "Install with: pip install 'thai-ai-gateway[prod]'"
                )
            url = (redis_url or os.getenv("GATEWAY_REDIS_URL", "")).strip()
            if not url:
                raise ValueError("redis_url or GATEWAY_REDIS_URL is required")
            self._client = redis.Redis.from_url(
                url, decode_responses=True, socket_timeout=2.0, socket_connect_timeout=2.0
            )

    def _redis_scope_key(self, ou_id: str, acl_groups: Optional[List[str]], model_key: str) -> str:
        norm_acl = json.dumps(sorted(set(acl_groups or ["default"])), separators=(",", ":"))
        acl_hash = hashlib.sha256(norm_acl.encode("utf-8")).hexdigest()
        return f"{self.key_prefix}{ou_id}:{acl_hash}:{model_key}"

    def lookup(
        self,
        ou_id: str,
        acl_groups: Optional[List[str]],
        model_key: str,
        prompt_text: str,
        threshold: float = 0.94,
    ) -> Optional[Dict[str, Any]]:
        rkey = self._redis_scope_key(ou_id, acl_groups, model_key)
        raw_items = self._client.lrange(rkey, 0, max(0, self.max_entries - 1))
        if not raw_items:
            return None

        now = time.time()
        exact_hash = hashlib.sha256(prompt_text.strip().lower().encode("utf-8")).hexdigest()
        live_entries: List[Dict[str, Any]] = []
        for raw in raw_items:
            try:
                item = json.loads(raw)
                if float(item.get("expires_at", 0)) > now:
                    live_entries.append(item)
            except Exception:
                continue
        if not live_entries:
            return None

        for entry in live_entries:
            if entry.get("exact_hash") == exact_hash:
                return dict(entry)

        q_vec = _embed_384(prompt_text)
        best_score = 0.0
        best_entry: Optional[Dict[str, Any]] = None
        for entry in live_entries:
            vec = entry.get("vector")
            if isinstance(vec, list) and len(vec) == len(q_vec):
                sim = _cosine(q_vec, vec)
                if sim > best_score:
                    best_score = sim
                    best_entry = entry
        if best_entry is not None and best_score >= threshold:
            hit = dict(best_entry)
            hit["similarity"] = round(best_score, 4)
            return hit
        return None

    def put(
        self,
        ou_id: str,
        acl_groups: Optional[List[str]],
        model_key: str,
        prompt_text: str,
        response_text: str,
        prompt_tokens_saved: int,
        completion_tokens_saved: int,
        ttl_seconds: int = 3600,
    ) -> None:
        rkey = self._redis_scope_key(ou_id, acl_groups, model_key)
        exact_hash = hashlib.sha256(prompt_text.strip().lower().encode("utf-8")).hexdigest()
        record = {
            "exact_hash": exact_hash,
            "vector": _embed_384(prompt_text),
            "response_text": response_text,
            "prompt_tokens_saved": int(prompt_tokens_saved),
            "completion_tokens_saved": int(completion_tokens_saved),
            "expires_at": time.time() + int(ttl_seconds),
        }
        payload = json.dumps(record, ensure_ascii=False)
        if hasattr(self._client, "pipeline"):
            pipe = self._client.pipeline(transaction=True)
            pipe.lpush(rkey, payload)
            pipe.ltrim(rkey, 0, max(0, self.max_entries - 1))
            pipe.expire(rkey, int(ttl_seconds))
            pipe.execute()
        else:
            self._client.lpush(rkey, payload)
            self._client.ltrim(rkey, 0, max(0, self.max_entries - 1))
            self._client.expire(rkey, int(ttl_seconds))


def create_rate_limiter(
    redis_url: Optional[str] = None,
    window_seconds: int = 60,
) -> Any:
    """Return Redis limiter when `redis_url`/`GATEWAY_REDIS_URL` is configured, else in-memory."""
    url = (redis_url if redis_url is not None else os.getenv("GATEWAY_REDIS_URL", "")).strip()
    if url.startswith(("redis://", "rediss://")):
        return RedisSlidingWindowRateLimiter(redis_url=url, window_seconds=window_seconds)
    return SlidingWindowRateLimiter(window_seconds=window_seconds)


def create_semantic_cache(
    redis_url: Optional[str] = None,
    max_entries: int = 2000,
) -> Any:
    """Return Redis ACL semantic cache when `redis_url`/`GATEWAY_REDIS_URL` is configured, else in-memory."""
    url = (redis_url if redis_url is not None else os.getenv("GATEWAY_REDIS_URL", "")).strip()
    if url.startswith(("redis://", "rediss://")):
        return RedisAclSemanticCache(redis_url=url, max_entries=min(max_entries, 200))
    return AclSemanticCache(max_entries=max_entries)
