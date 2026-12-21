"""Tests for pluggable Storage/RateLimiter/SemanticCache protocols & multi-replica Redis/Postgres backends."""

import os
import time
import unittest

from thai_ai_gateway.optimizer.token_optimizer import AclSemanticCache
from thai_ai_gateway.security.rate_limiter import SlidingWindowRateLimiter
from thai_ai_gateway.storage import (
    GatewayStoreProtocol,
    PostgresGatewayStore,
    RateLimiterProtocol,
    RedisAclSemanticCache,
    RedisSlidingWindowRateLimiter,
    SemanticCacheProtocol,
    SqliteGatewayStore,
)


class _FakeRedisClient:
    """Thread-minimal in-process Redis mock verifying multi-replica sharing across two gateway instances."""

    def __init__(self) -> None:
        self._zsets = {}
        self._lists = {}

    def zremrangebyscore(self, key: str, min_score, max_score) -> None:
        cutoff = float(max_score)
        bucket = self._zsets.get(key, {})
        self._zsets[key] = {m: s for m, s in bucket.items() if s > cutoff}

    def zcard(self, key: str) -> int:
        return len(self._zsets.get(key, {}))

    def zadd(self, key: str, mapping: dict) -> None:
        bucket = self._zsets.setdefault(key, {})
        bucket.update(mapping)

    def pexpire(self, key: str, ms: int) -> None:
        pass

    def lpush(self, key: str, value: str) -> None:
        self._lists.setdefault(key, []).insert(0, value)

    def lrange(self, key: str, start: int, end: int):
        return list(self._lists.get(key, []))[start : end + 1]

    def ltrim(self, key: str, start: int, end: int) -> None:
        self._lists[key] = list(self._lists.get(key, []))[start : end + 1]

    def expire(self, key: str, seconds: int) -> None:
        pass


class TestDistributedStateProtocols(unittest.TestCase):
    def test_protocol_conformance(self) -> None:
        store = SqliteGatewayStore(":memory:", seed_defaults=False)
        try:
            self.assertIsInstance(store, GatewayStoreProtocol)
            self.assertIsInstance(SlidingWindowRateLimiter(), RateLimiterProtocol)
            self.assertIsInstance(AclSemanticCache(), SemanticCacheProtocol)

            fake_r = _FakeRedisClient()
            self.assertIsInstance(RedisSlidingWindowRateLimiter(client=fake_r), RateLimiterProtocol)
            self.assertIsInstance(RedisAclSemanticCache(client=fake_r), SemanticCacheProtocol)
        finally:
            store.close()

    def test_two_replicas_share_rate_limit_with_zero_drift(self) -> None:
        shared_redis = _FakeRedisClient()
        pod_a = RedisSlidingWindowRateLimiter(client=shared_redis, window_seconds=60)
        pod_b = RedisSlidingWindowRateLimiter(client=shared_redis, window_seconds=60)

        # Total limit = 3 across BOTH pods combined
        self.assertEqual(pod_a.check_and_consume("user:bob", 3), (True, 1))
        self.assertEqual(pod_b.check_and_consume("user:bob", 3), (True, 2))
        self.assertEqual(pod_a.check_and_consume("user:bob", 3), (True, 3))
        self.assertEqual(pod_b.check_and_consume("user:bob", 3), (False, 3))

    def test_two_replicas_share_cache_with_strict_acl_isolation(self) -> None:
        shared_redis = _FakeRedisClient()
        pod_a = RedisAclSemanticCache(client=shared_redis)
        pod_b = RedisAclSemanticCache(client=shared_redis)

        pod_a.put(
            ou_id="ou_hr",
            acl_groups=["hr_confidential"],
            model_key="auto",
            prompt_text="What is the bonus pool?",
            response_text="Secret HR Bonus 2026",
            prompt_tokens_saved=100,
            completion_tokens_saved=50,
            ttl_seconds=300,
        )
        # Same OU + same ACL hits across pod B
        hit = pod_b.lookup("ou_hr", ["hr_confidential"], "auto", "What is the bonus pool?")
        self.assertIsNotNone(hit)
        self.assertEqual(hit["response_text"], "Secret HR Bonus 2026")
        # Different ACL group MUST miss
        miss = pod_b.lookup("ou_hr", ["general"], "auto", "What is the bonus pool?")
        self.assertIsNone(miss)

    @unittest.skipUnless(
        os.getenv("GATEWAY_DATABASE_URL", "").startswith(("postgres://", "postgresql://")),
        "GATEWAY_DATABASE_URL not configured",
    )
    def test_live_postgres_store_smoke(self) -> None:
        store = PostgresGatewayStore(seed_defaults=True)
        try:
            self.assertIsInstance(store, GatewayStoreProtocol)
            ous = store.list_ous()
            self.assertGreaterEqual(len(ous), 1)
            store.set_policy("ci_probe_key", {"ok": True, "ts": time.time()})
            self.assertTrue(store.get_policy("ci_probe_key").get("ok"))
        finally:
            store.close()

    @unittest.skipUnless(
        os.getenv("GATEWAY_REDIS_URL", "").startswith(("redis://", "rediss://")),
        "GATEWAY_REDIS_URL not configured",
    )
    def test_live_redis_limiter_and_cache_smoke(self) -> None:
        rl = RedisSlidingWindowRateLimiter(window_seconds=30)
        key = f"ci:{time.time_ns()}"
        self.assertTrue(rl.check_and_consume(key, 2)[0])
        self.assertTrue(rl.check_and_consume(key, 2)[0])
        self.assertFalse(rl.check_and_consume(key, 2)[0])

        sc = RedisAclSemanticCache()
        sc.put("ou_ci", ["g1"], "auto", "ci test prompt", "ci cached answer", 10, 5, ttl_seconds=60)
        hit = sc.lookup("ou_ci", ["g1"], "auto", "ci test prompt")
        self.assertIsNotNone(hit)
        self.assertEqual(hit["response_text"], "ci cached answer")


if __name__ == "__main__":
    unittest.main()
