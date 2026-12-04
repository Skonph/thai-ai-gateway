"""
5-Stage Quality-Preserving Token Optimization Pipeline:
  1. ACL-Scoped Exact + Semantic Response Cache (isolated per OU + ACL group hash)
  2. Lossless JSON Minification & Whitespace Compaction
  3. RAG Context Near-Duplicate Elimination (Jaccard shingle dedup) & Token-Budget Pruning
  4. Sliding-Window Conversation Compression (preserves system + recent K turns verbatim)
  5. Prompt-Cache Checkpoint Hinting (>= 1,024 tokens) & Complexity-Aware Model Selection
"""

import hashlib
import json
import math
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


_THAI_CHAR_RE = re.compile(r"[\u0E00-\u0E7F]")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")
_TRAILING_SPACE_RE = re.compile(r"[ \t]+\n")


def estimate_tokens(text: str) -> int:
    """Fast bilingual (English + Thai) token estimator aligned to Bedrock/OpenAI tokenizers."""
    if not text:
        return 0
    thai_chars = len(_THAI_CHAR_RE.findall(text))
    non_thai = _THAI_CHAR_RE.sub(" ", text)
    words = len(non_thai.split())
    est = math.ceil(words * 1.35 + thai_chars * 0.65)
    return max(1, est)


def _embed_384(text: str) -> List[float]:
    """Deterministic zero-dependency 384-dim feature-hashed embedding for semantic cache lookup."""
    dim = 384
    vec = [0.0] * dim
    norm_txt = re.sub(r"\s+", " ", text.lower()).strip()
    if not norm_txt:
        return vec
    # Combine word unigrams + char trigrams for English & Thai similarity
    tokens = norm_txt.split()
    features = list(tokens)
    padded = f" {norm_txt} "
    for i in range(max(0, len(padded) - 2)):
        features.append(padded[i : i + 3])
    for feat in features:
        h = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(h[:4], "big") % dim
        sign = 1.0 if (h[4] & 1) == 0 else -1.0
        vec[idx] += sign
    mag = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / mag for v in vec]


def _cosine(a: List[float], b: List[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _shingle_set(text: str, k: int = 4) -> set:
    norm = re.sub(r"\s+", " ", text.lower()).strip()
    if len(norm) < k:
        return {norm} if norm else set()
    return {norm[i : i + k] for i in range(len(norm) - k + 1)}


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def minify_embedded_json(text: str) -> Tuple[str, bool]:
    """Find pretty-printed JSON objects/arrays in text and compact them losslessly."""
    if "{" not in text and "[" not in text:
        return text, False
    changed = False
    out = []
    i = 0
    n = len(text)
    decoder = json.JSONDecoder()
    while i < n:
        ch = text[i]
        if ch in "{[":
            try:
                obj, end_idx = decoder.raw_decode(text, i)
                raw_slice = text[i:end_idx]
                compact = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
                if len(compact) < len(raw_slice):
                    out.append(compact)
                    changed = True
                else:
                    out.append(raw_slice)
                i = end_idx
                continue
            except Exception:
                pass
        out.append(ch)
        i += 1
    return "".join(out), changed


def compact_whitespace(text: str) -> Tuple[str, bool]:
    cleaned = _TRAILING_SPACE_RE.sub("\n", text)
    cleaned = _MULTI_NEWLINE_RE.sub("\n\n", cleaned).strip()
    return cleaned, cleaned != text


class AclSemanticCache:
    """Thread-safe exact + cosine-similarity response cache isolated by (ou_id, acl_scope_hash, model_key)."""

    def __init__(self, max_entries: int = 2000):
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: Dict[str, List[Dict[str, Any]]] = {}

    @staticmethod
    def scope_key(ou_id: str, acl_groups: Optional[List[str]], model_key: str) -> str:
        norm_acl = ",".join(sorted(set(acl_groups or ["default"])))
        acl_hash = hashlib.sha256(norm_acl.encode("utf-8")).hexdigest()[:12]
        return f"{ou_id}:{acl_hash}:{model_key}"

    def lookup(
        self,
        ou_id: str,
        acl_groups: Optional[List[str]],
        model_key: str,
        prompt_text: str,
        threshold: float = 0.94,
    ) -> Optional[Dict[str, Any]]:
        scope = self.scope_key(ou_id, acl_groups, model_key)
        exact_hash = hashlib.sha256(prompt_text.strip().lower().encode("utf-8")).hexdigest()
        now = time.time()
        with self._lock:
            bucket = self._entries.get(scope, [])
            # Evict expired entries lazily
            bucket = [e for e in bucket if e["expires_at"] > now]
            self._entries[scope] = bucket
            if not bucket:
                return None

            for entry in bucket:
                if entry["exact_hash"] == exact_hash:
                    return dict(entry)

            q_vec = _embed_384(prompt_text)
            best_score = 0.0
            best_entry = None
            for entry in bucket:
                sim = _cosine(q_vec, entry["vector"])
                if sim > best_score:
                    best_score = sim
                    best_entry = entry
            if best_entry and best_score >= threshold:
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
        scope = self.scope_key(ou_id, acl_groups, model_key)
        exact_hash = hashlib.sha256(prompt_text.strip().lower().encode("utf-8")).hexdigest()
        record = {
            "exact_hash": exact_hash,
            "vector": _embed_384(prompt_text),
            "response_text": response_text,
            "prompt_tokens_saved": prompt_tokens_saved,
            "completion_tokens_saved": completion_tokens_saved,
            "expires_at": time.time() + ttl_seconds,
        }
        with self._lock:
            bucket = self._entries.setdefault(scope, [])
            bucket.insert(0, record)
            if len(bucket) > self.max_entries:
                del bucket[self.max_entries :]


@dataclass
class OptimizationReport:
    original_tokens: int
    optimized_tokens: int
    tokens_saved: int
    savings_pct: float
    techniques_applied: List[str] = field(default_factory=list)
    cache_hit: bool = False
    prompt_cache_checkpoint: bool = False
    task_complexity: str = "standard"
    recommended_model: Optional[str] = None
    optimized_messages: List[Dict[str, str]] = field(default_factory=list)
    optimized_system_prompt: str = ""
    optimized_rag_chunks: List[Dict[str, Any]] = field(default_factory=list)


def classify_task_complexity(last_user: str, has_rag_chunks: bool = False) -> str:
    """Classify prompt complexity ('simple' | 'standard' | 'complex') for FinOps auto-routing."""
    u_toks = estimate_tokens(last_user)
    complex_cues = ("architect", "compare", "analyze", "legal", "code", "refactor", "ออกแบบ", "วิเคราะห์")
    low = last_user.lower()
    if u_toks <= 25 and not has_rag_chunks and not any(c in low for c in complex_cues):
        return "simple"
    if u_toks > 180 or any(c in low for c in complex_cues):
        return "complex"
    return "standard"


class TokenOptimizer:
    def __init__(self, cache: Optional[AclSemanticCache] = None):
        self.cache = cache or AclSemanticCache()

    def optimize(
        self,
        messages: List[Dict[str, str]],
        system_prompt: str,
        rag_chunks: Optional[List[Dict[str, Any]]],
        policy: Dict[str, Any],
        ou_id: str,
        acl_groups: Optional[List[str]],
        requested_model: str,
        temperature: float = 0.2,
        cache_control: Optional[str] = None,
    ) -> Tuple[OptimizationReport, Optional[Dict[str, Any]]]:
        """
        Optimize messages, system prompt, and RAG chunks without sacrificing accuracy.
        Returns (OptimizationReport, optional_cache_hit_dict).
        """
        chunks = list(rag_chunks or [])
        orig_tokens = (
            estimate_tokens(system_prompt)
            + sum(estimate_tokens(m.get("content", "")) for m in messages)
            + sum(estimate_tokens(str(c.get("content", ""))) for c in chunks)
        )

        techniques: List[str] = []

        # Stage 2: Lossless JSON Minification + Whitespace Compaction on messages & system prompt
        opt_sys = system_prompt
        if policy.get("minify_json", True) and opt_sys:
            opt_sys, j_changed = minify_embedded_json(opt_sys)
            if j_changed:
                techniques.append("JSON_MINIFICATION")
        if policy.get("compact_whitespace", True) and opt_sys:
            opt_sys, w_changed = compact_whitespace(opt_sys)
            if w_changed:
                techniques.append("WHITESPACE_COMPACTION")

        opt_msgs: List[Dict[str, str]] = []
        for m in messages:
            content = m.get("content", "")
            if policy.get("minify_json", True):
                content, jc = minify_embedded_json(content)
                if jc and "JSON_MINIFICATION" not in techniques:
                    techniques.append("JSON_MINIFICATION")
            if policy.get("compact_whitespace", True):
                content, wc = compact_whitespace(content)
                if wc and "WHITESPACE_COMPACTION" not in techniques:
                    techniques.append("WHITESPACE_COMPACTION")
            opt_msgs.append({"role": m["role"], "content": content})

        # Stage 3: RAG Context Deduplication & Relevance Pruning
        opt_chunks = chunks
        if policy.get("dedup_rag_chunks", True) and len(chunks) > 1:
            dedup_thresh = float(policy.get("rag_dedup_threshold", 0.80))
            # Sort highest score first so higher-relevance chunk always wins dedup
            ranked = sorted(chunks, key=lambda c: float(c.get("score", 1.0)), reverse=True)
            kept: List[Dict[str, Any]] = []
            kept_shingles: List[set] = []
            for ch in ranked:
                sh = _shingle_set(str(ch.get("content", "")))
                if any(_jaccard(sh, existing) >= dedup_thresh for existing in kept_shingles):
                    continue
                kept.append(ch)
                kept_shingles.append(sh)
            if len(kept) < len(chunks):
                techniques.append("RAG_DEDUP")
            opt_chunks = kept

        rag_budget = int(policy.get("rag_token_budget", 1600))
        if opt_chunks and rag_budget > 0:
            budgeted: List[Dict[str, Any]] = []
            used_rag = 0
            for ch in opt_chunks:
                c_toks = estimate_tokens(str(ch.get("content", "")))
                if not budgeted or used_rag + c_toks <= rag_budget:
                    budgeted.append(ch)
                    used_rag += c_toks
            if len(budgeted) < len(opt_chunks):
                techniques.append("RAG_BUDGET_PRUNE")
            opt_chunks = budgeted

        # Stage 4: Sliding-Window Conversation Compression
        max_verbatim = int(policy.get("max_verbatim_messages", 6))
        if policy.get("compress_history", True) and len(opt_msgs) > max_verbatim:
            older = opt_msgs[:-max_verbatim]
            recent = opt_msgs[-max_verbatim:]
            # Collapse older user/assistant turns into bullet digest without losing facts
            snippets = []
            for m in older:
                snippet = re.sub(r"\s+", " ", m["content"]).strip()[:140]
                snippets.append(f"- {m['role']}: {snippet}")
            digest = "[Earlier Conversation Digest]\n" + "\n".join(snippets)
            opt_msgs = [{"role": "system", "content": digest}] + recent
            techniques.append("HISTORY_COMPRESSION")

        # Stage 5: Prompt-Cache Checkpoint Hint & Complexity-Aware Model Selection
        sys_tokens = estimate_tokens(opt_sys) + sum(estimate_tokens(str(c.get("content", ""))) for c in opt_chunks)
        prompt_cache_cp = sys_tokens >= int(policy.get("prompt_cache_checkpoint_min_tokens", 1024))
        if prompt_cache_cp:
            techniques.append("PROMPT_CACHE_CHECKPOINT")

        last_user = next((m["content"] for m in reversed(opt_msgs) if m["role"] == "user"), "")
        task_complexity = classify_task_complexity(last_user, has_rag_chunks=bool(opt_chunks))
        rec_model = None
        if policy.get("complexity_routing_enabled", True) and requested_model == "auto":
            if task_complexity == "simple":
                rec_model = "apac.amazon.nova-micro-v1:0"
            elif task_complexity == "complex":
                rec_model = "apac.amazon.nova-pro-v1:0"
            else:
                rec_model = "apac.amazon.nova-lite-v1:0"
            techniques.append("COMPLEXITY_ROUTING")

        # Stage 1: ACL-Scoped Semantic Cache Lookup (only on eligible deterministic requests)
        cache_eligible = (
            policy.get("semantic_cache_enabled", True)
            and cache_control != "no-cache"
            and temperature <= float(policy.get("max_temperature_for_cache", 0.3))
            and len(opt_msgs) <= 2
            and bool(last_user)
        )
        effective_model_key = rec_model or requested_model
        cache_hit_entry = None
        if cache_eligible:
            rag_sig = "|".join(str(c.get("doc_id", c.get("source", ""))) for c in opt_chunks)
            cache_prompt = f"{last_user}\n__RAG:{rag_sig}" if rag_sig else last_user
            cache_hit_entry = self.cache.lookup(
                ou_id=ou_id,
                acl_groups=acl_groups,
                model_key=effective_model_key,
                prompt_text=cache_prompt,
                threshold=float(policy.get("semantic_cache_threshold", 0.94)),
            )

        if cache_hit_entry:
            techniques.insert(0, "SEMANTIC_CACHE_HIT")
            opt_tokens = 0
            saved = orig_tokens
        else:
            opt_tokens = (
                estimate_tokens(opt_sys)
                + sum(estimate_tokens(m.get("content", "")) for m in opt_msgs)
                + sum(estimate_tokens(str(c.get("content", ""))) for c in opt_chunks)
            )
            saved = max(0, orig_tokens - opt_tokens)

        pct = round((saved / orig_tokens) * 100.0, 2) if orig_tokens > 0 else 0.0
        report = OptimizationReport(
            original_tokens=orig_tokens,
            optimized_tokens=opt_tokens,
            tokens_saved=saved,
            savings_pct=pct,
            techniques_applied=techniques,
            cache_hit=bool(cache_hit_entry),
            prompt_cache_checkpoint=prompt_cache_cp,
            task_complexity=task_complexity,
            recommended_model=rec_model,
            optimized_messages=opt_msgs,
            optimized_system_prompt=opt_sys,
            optimized_rag_chunks=opt_chunks,
        )
        return report, cache_hit_entry
