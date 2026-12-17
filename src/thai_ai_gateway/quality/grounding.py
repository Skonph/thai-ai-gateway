"""
Deterministic Zero-Dependency Grounding, Citation & Numeric Fidelity Verifier.

Computes claim groundedness, inline citation validity (`[1]..[K]`), numeric/date
fidelity against authorized RAG chunks, and optional JSON schema validation. Also
provides deterministic citation attribution, fabricated-tag stripping, and safe
extractive cited fallback / bilingual abstention builders.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

_TOKEN_RE = re.compile(r"[A-Za-z0-9\u0E00-\u0E7F]{2,}")
_CITATION_TAG_RE = re.compile(r"\[(\d{1,3})\]")
_STANDALONE_NUM_RE = re.compile(r"(?<![A-Za-z0-9_.\-/])\d+(?:[.,]\d+)?%?(?![A-Za-z0-9_.\-/])")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

_STOPWORDS: Set[str] = {
    "the", "and", "for", "are", "was", "were", "with", "this", "that", "from", "have", "has",
    "had", "not", "but", "can", "will", "would", "should", "could", "all", "any", "into",
    "about", "only", "using", "based", "when", "where", "which", "who", "what", "why", "how",
    "คุณ", "และ", "หรือ", "ใน", "ของ", "ที่", "ได้", "เป็น", "มี", "ไม่", "ให้", "กับ", "จาก", "ตาม", "นี้", "นั้น",
}


def _content_tokens(text: str) -> Set[str]:
    cleaned = _CITATION_TAG_RE.sub(" ", text or "")
    toks = {t.lower() for t in _TOKEN_RE.findall(cleaned)}
    return {t for t in toks if t not in _STOPWORDS}


def _split_sentences(text: str) -> List[str]:
    clean = (text or "").strip()
    if not clean:
        return []
    parts = [p.strip() for p in _SENTENCE_SPLIT_RE.split(clean) if p and p.strip()]
    # Ignore trailing Sources footer when scoring sentences
    out: List[str] = []
    for p in parts:
        if p.lower().startswith("sources:") or p.lower().startswith("source references:"):
            break
        if p.startswith("- [") and "| doc_id=" in p:
            continue
        out.append(p)
    return out


def _sentence_overlap(sent_tokens: Set[str], chunk_tokens: Set[str]) -> float:
    if len(sent_tokens) < 2:
        return 1.0
    if not chunk_tokens:
        return 0.0
    denom = max(1, min(len(sent_tokens), 8))
    return min(1.0, len(sent_tokens & chunk_tokens) / denom)


def extract_citation_indices(text: str) -> List[int]:
    return [int(m.group(1)) for m in _CITATION_TAG_RE.finditer(text or "")]


def strip_fabricated_citations(answer: str, max_index: int) -> Tuple[str, bool]:
    """Remove `[N]` markers that are out of range (`N < 1` or `N > max_index`)."""
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        idx = int(match.group(1))
        if 1 <= idx <= max_index:
            return match.group(0)
        changed = True
        return ""

    cleaned = _CITATION_TAG_RE.sub(_repl, answer or "")
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned).replace(" .", ".").replace(" ,", ",").strip()
    return cleaned, changed


def auto_attribute_inline_citations(
    answer: str,
    rag_chunks: Optional[List[Dict[str, Any]]],
    min_overlap: float = 0.40,
) -> Tuple[str, bool]:
    """Deterministically attach `[idx]` markers to factual sentences lacking inline citations."""
    chunks = list(rag_chunks or [])
    if not chunks or not (answer or "").strip():
        return answer, False

    chunk_token_sets = [_content_tokens(str(c.get("content", ""))) for c in chunks]
    lines = (answer or "").splitlines()
    new_lines: List[str] = []
    changed = False

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("sources:"):
            new_lines.append(line)
            continue
        if _CITATION_TAG_RE.search(stripped):
            new_lines.append(line)
            continue
        s_toks = _content_tokens(stripped)
        if len(s_toks) < 2:
            new_lines.append(line)
            continue
        best_idx = 0
        best_score = 0.0
        for idx, c_toks in enumerate(chunk_token_sets, start=1):
            sc = _sentence_overlap(s_toks, c_toks)
            if sc > best_score:
                best_score = sc
                best_idx = idx
        if best_idx > 0 and best_score >= min_overlap:
            if stripped.endswith((".", "!", "?")):
                new_lines.append(f"{line[:-1]} [{best_idx}]{line[-1]}")
            else:
                new_lines.append(f"{line} [{best_idx}]")
            changed = True
        else:
            new_lines.append(line)

    return "\n".join(new_lines), changed


def verify_response_grounding(
    answer: str,
    source_manifest: Optional[List[Dict[str, Any]]],
    rag_chunks: Optional[List[Dict[str, Any]]],
    query: str = "",
    response_schema: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Verify inline citations `[1]..[K]`, sentence-level RAG groundedness, numeric fidelity,
    and optional JSON schema conformance.
    """
    manifest = list(source_manifest or [])
    chunks = list(rag_chunks or [])
    max_idx = len(manifest)

    cited_all = extract_citation_indices(answer)
    valid_cited = sorted({n for n in cited_all if 1 <= n <= max_idx})
    invalid_cited = sorted({n for n in cited_all if n < 1 or n > max_idx})

    chunk_tokens = [_content_tokens(str(c.get("content", ""))) for c in chunks]
    sentences = _split_sentences(answer)

    unsupported_claims: List[str] = []
    sent_scores: List[float] = []
    cited_sentences = 0
    factual_sentences = 0
    chunk_best_support: Dict[int, float] = {i: 0.0 for i in range(1, max_idx + 1)}

    if chunks:
        for sent in sentences:
            s_toks = _content_tokens(sent)
            if len(s_toks) < 2:
                continue
            factual_sentences += 1
            tags_in_sent = [n for n in extract_citation_indices(sent) if 1 <= n <= max_idx]
            if tags_in_sent:
                cited_sentences += 1
                sc = max(_sentence_overlap(s_toks, chunk_tokens[n - 1]) for n in tags_in_sent)
                for n in tags_in_sent:
                    chunk_best_support[n] = max(chunk_best_support[n], sc)
            else:
                best_sc = 0.0
                best_i = 0
                for idx, c_toks in enumerate(chunk_tokens, start=1):
                    ov = _sentence_overlap(s_toks, c_toks)
                    if ov > best_sc:
                        best_sc = ov
                        best_i = idx
                sc = best_sc
                if best_i > 0:
                    chunk_best_support[best_i] = max(chunk_best_support[best_i], sc)
            sent_scores.append(sc)
            if sc < 0.35:
                unsupported_claims.append(sent[:160])

        groundedness_score = round(sum(sent_scores) / len(sent_scores), 4) if sent_scores else 0.0
        citation_coverage = round(cited_sentences / factual_sentences, 4) if factual_sentences else 0.0
    else:
        groundedness_score = 1.0
        citation_coverage = 1.0

    # Numeric fidelity: standalone numbers in answer (excluding [N] citations) must appear in sources or user query
    unverified_numbers: List[str] = []
    numeric_fidelity = 1.0
    if chunks:
        ans_no_cites = _CITATION_TAG_RE.sub(" ", answer or "")
        ans_nums = [m.group(0).replace(",", "") for m in _STANDALONE_NUM_RE.finditer(ans_no_cites)]
        if ans_nums:
            source_blob = (query or "") + "\n" + "\n".join(str(c.get("content", "")) for c in chunks)
            src_nums = {m.group(0).replace(",", "") for m in _STANDALONE_NUM_RE.finditer(source_blob)}
            matched_nums = 0
            for num in ans_nums:
                if num in src_nums or num.rstrip("%") in src_nums or num in source_blob:
                    matched_nums += 1
                else:
                    unverified_numbers.append(num)
            numeric_fidelity = round(matched_nums / len(ans_nums), 4)

    # Optional JSON schema validation
    schema_valid = True
    missing_schema_keys: List[str] = []
    req_keys = (response_schema or {}).get("required_keys") or []
    if req_keys:
        try:
            raw_json = (answer or "").strip()
            if raw_json.startswith("```"):
                raw_json = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_json, flags=re.IGNORECASE).strip()
            parsed = json.loads(raw_json)
            if not isinstance(parsed, dict):
                schema_valid = False
                missing_schema_keys = [str(k) for k in req_keys]
            else:
                for k in req_keys:
                    if str(k) not in parsed:
                        missing_schema_keys.append(str(k))
                schema_valid = len(missing_schema_keys) == 0
        except Exception:
            schema_valid = False
            missing_schema_keys = [str(k) for k in req_keys]

    # Build traceable citation records enriched with verification status
    citations_out: List[Dict[str, Any]] = []
    valid_cited_set = set(valid_cited)
    for item in manifest:
        idx = int(item["index"])
        citations_out.append(
            {
                **item,
                "cited_in_response": idx in valid_cited_set,
                "support_score": round(chunk_best_support.get(idx, 0.0), 4),
            }
        )

    return {
        "groundedness_score": groundedness_score,
        "citation_coverage": citation_coverage,
        "numeric_fidelity": numeric_fidelity,
        "valid_citation_indices": valid_cited,
        "invalid_citations": invalid_cited,
        "unsupported_claims": unsupported_claims[:10],
        "unverified_numbers": sorted(set(unverified_numbers))[:10],
        "schema_valid": schema_valid,
        "missing_schema_keys": missing_schema_keys,
        "citations": citations_out,
    }


def build_verified_sources_footer(citations: List[Dict[str, Any]]) -> str:
    """Render concise deterministic citation provenance footer for client visibility."""
    chosen = [c for c in citations if c.get("cited_in_response")] or citations[:3]
    if not chosen:
        return ""
    lines = ["", "Sources:"]
    for c in chosen:
        lines.append(
            f"- {c['citation_id']} doc_id={c['doc_id']} | {c['source']} (sha256:{str(c['chunk_sha256'])[:12]})"
        )
    return "\n".join(lines)


def build_extractive_cited_fallback(
    query: str,
    source_manifest: List[Dict[str, Any]],
    rag_chunks: List[Dict[str, Any]],
    include_footer: bool = True,
) -> str:
    """
    Construct a 100%-grounded response directly from verified authorized RAG chunks
    with exact inline `[N]` citations when generative output fails grounding checks.
    """
    if not rag_chunks or not source_manifest:
        return build_abstention_response()

    q_toks = _content_tokens(query)
    scored: List[Tuple[float, Dict[str, Any], str]] = []
    for item, ch in zip(source_manifest, rag_chunks):
        content = re.sub(r"\s+", " ", str(ch.get("content", "") or "")).strip()
        if not content:
            continue
        c_toks = _content_tokens(content)
        overlap = len(q_toks & c_toks) / max(1, len(q_toks)) if q_toks else 0.0
        rank = overlap + float(item.get("score", 0.5)) * 0.35
        scored.append((rank, item, content))

    scored.sort(key=lambda x: x[0], reverse=True)
    top = scored[:3]
    if not top:
        return build_abstention_response()

    body_lines = ["Verified response grounded directly in authorized sources:"]
    used_items: List[Dict[str, Any]] = []
    for _, item, content in top:
        snippet = content if len(content) <= 320 else content[:317] + "..."
        body_lines.append(f"- {snippet} {item['citation_id']}")
        used_items.append({**item, "cited_in_response": True})

    if include_footer:
        body_lines.append(build_verified_sources_footer(used_items).lstrip("\n"))

    return "\n".join(body_lines)


def build_abstention_response() -> str:
    return (
        "Insufficient verified evidence in authorized sources to answer reliably without speculation. "
        "(ข้อมูลอ้างอิงที่ได้รับอนุญาตยังไม่เพียงพอสำหรับตอบคำถามนี้อย่างมั่นใจ กรุณาตรวจสอบเอกสารต้นฉบับเพิ่มเติม)"
    )
