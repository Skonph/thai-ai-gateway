"""
Zero-Dependency Bilingual (Thai + English) Multi-Strategy Document Chunker.

Supports 4 production chunking strategies for RAG ingestion:
  - `fixed`: Overlapping character-window splitter aligned on whitespace/Thai cues
  - `recursive_sentence`: Recursive paragraph -> line -> sentence -> word/char packing
  - `hierarchical`: Heading/legal-clause parser (Markdown `#`, Thai `ข้อ/มาตรา/หมวด`,
    English `Section/Chapter`) emitting parent section nodes + linked child sub-chunks
  - `semantic`: Sentence/paragraph boundary detector using deterministic 384-dim
    feature-hashed cosine similarity drops (reuses `_embed_384` & `_cosine`)
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

from ..optimizer.token_optimizer import _cosine, _embed_384, estimate_tokens
from .input_quality import clean_text

VALID_CHUNKING_STRATEGIES: Tuple[str, ...] = (
    "fixed",
    "recursive_sentence",
    "hierarchical",
    "semantic",
)
MAX_DOCUMENT_CHARS = 200_000
MAX_SEMANTIC_UNITS = 1000

_HEADING_RE = re.compile(
    r"^(?:(#{1,6})\s+(.+)|((?:มาตรา|ข้อ|หมวด)\s*\d+(?:\.\d+)*[^\n]*)|((?:Section|Chapter|Article)\s+\d+(?:\.\d+)*[^\n]*))$",
    re.IGNORECASE,
)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")


def _sha256_short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_chunk_record(
    *,
    doc_id: str,
    chunk_index: int,
    chunk_type: str,
    content: str,
    parent_id: Optional[str] = None,
    section_path: str = "",
) -> Dict[str, Any]:
    digest = _sha256_short(content)
    prefix = doc_id or "doc"
    chunk_id = f"{prefix}:{chunk_type}:{chunk_index}:{digest[:8]}"
    return {
        "chunk_id": chunk_id,
        "chunk_index": chunk_index,
        "chunk_type": chunk_type,
        "parent_id": parent_id,
        "section_path": section_path,
        "content": content,
        "char_count": len(content),
        "estimated_tokens": estimate_tokens(content),
        "content_sha256": digest,
    }


def _split_fixed(text: str, chunk_size: int = 550, chunk_overlap: int = 90) -> List[str]:
    cleaned = text.strip()
    if not cleaned:
        return []
    size = max(50, int(chunk_size))
    overlap = max(0, min(int(chunk_overlap), size // 2))
    if len(cleaned) <= size:
        return [cleaned]

    chunks: List[str] = []
    start = 0
    n = len(cleaned)
    while start < n:
        end = min(n, start + size)
        if end < n:
            # Prefer clean break at newline or space in the tail 40% of the window
            search_from = start + int(size * 0.6)
            nl_pos = cleaned.rfind("\n", search_from, end)
            sp_pos = cleaned.rfind(" ", search_from, end)
            split_at = max(nl_pos, sp_pos)
            if split_at > start:
                end = split_at
        piece = cleaned[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= n:
            break
        start = max(start + 1, end - overlap)
    return chunks


def _split_sentences(text: str) -> List[str]:
    parts: List[str] = []
    for para in re.split(r"\n{2,}", text.strip()):
        p = para.strip()
        if not p:
            continue
        sents = [s.strip() for s in _SENTENCE_SPLIT_RE.split(p) if s.strip()]
        if sents:
            parts.extend(sents)
        else:
            parts.append(p)
    return parts


def _pack_units(units: List[str], chunk_size: int, chunk_overlap: int, joiner: str = " ") -> List[str]:
    size = max(50, int(chunk_size))
    overlap = max(0, min(int(chunk_overlap), size // 2))
    chunks: List[str] = []
    cur: List[str] = []
    cur_len = 0

    for u in units:
        if len(u) > size:
            if cur:
                chunks.append(joiner.join(cur).strip())
                cur = []
                cur_len = 0
            chunks.extend(_split_fixed(u, size, overlap))
            continue
        add_len = len(u) + (len(joiner) if cur else 0)
        if cur and cur_len + add_len > size:
            chunks.append(joiner.join(cur).strip())
            if overlap > 0:
                tail: List[str] = []
                tail_len = 0
                for prev in reversed(cur):
                    p_add = len(prev) + (len(joiner) if tail else 0)
                    if tail and tail_len + p_add > overlap:
                        break
                    tail.insert(0, prev)
                    tail_len += p_add
                cur = tail
                cur_len = sum(len(x) for x in cur) + max(0, len(cur) - 1) * len(joiner)
            else:
                cur = []
                cur_len = 0
        cur.append(u)
        cur_len += len(u) + (len(joiner) if len(cur) > 1 else 0)

    if cur:
        chunks.append(joiner.join(cur).strip())
    return [c for c in chunks if c]


def _split_recursive_sentence(text: str, chunk_size: int = 550, chunk_overlap: int = 90) -> List[str]:
    cleaned = text.strip()
    if not cleaned:
        return []
    size = max(50, int(chunk_size))
    if len(cleaned) <= size:
        return [cleaned]
    paragraphs = [p.strip() for p in re.split(r"\n{2,}", cleaned) if p.strip()]
    units: List[str] = []
    for p in paragraphs:
        if len(p) <= size:
            units.append(p)
        else:
            units.extend(_split_sentences(p))
    return _pack_units(units, size, chunk_overlap, joiner="\n")


def _parse_heading(line: str) -> Optional[Tuple[int, str]]:
    m = _HEADING_RE.match(line.strip())
    if not m:
        return None
    if m.group(1):
        return len(m.group(1)), m.group(2).strip()
    if m.group(3):
        title = m.group(3).strip()
        lvl = 1 if title.startswith("หมวด") else 2
        return lvl, title
    if m.group(4):
        title = m.group(4).strip()
        lvl = 1 if title.lower().startswith("chapter") else 2
        return lvl, title
    return None


def _split_hierarchical(
    text: str,
    doc_id: str,
    chunk_size: int = 550,
    chunk_overlap: int = 90,
) -> List[Dict[str, Any]]:
    lines = text.splitlines()
    sections: List[Tuple[str, str]] = []
    stack: List[Tuple[int, str]] = []
    cur_lines: List[str] = []
    cur_path = "Root"

    def _flush() -> None:
        body = "\n".join(cur_lines).strip()
        if body:
            sections.append((cur_path, body))

    for ln in lines:
        hd = _parse_heading(ln)
        if hd is not None:
            _flush()
            cur_lines = [ln.strip()]
            lvl, title = hd
            while stack and stack[-1][0] >= lvl:
                stack.pop()
            stack.append((lvl, title))
            cur_path = " > ".join(t for _, t in stack)
        else:
            cur_lines.append(ln)
    _flush()

    if not sections:
        return []

    records: List[Dict[str, Any]] = []
    idx = 0
    for sec_path, body in sections:
        parent_rec = _make_chunk_record(
            doc_id=doc_id,
            chunk_index=idx,
            chunk_type="parent",
            content=body,
            parent_id=None,
            section_path=sec_path,
        )
        records.append(parent_rec)
        idx += 1

        if len(body) > chunk_size:
            sub_texts = _split_recursive_sentence(body, chunk_size=chunk_size, chunk_overlap=chunk_overlap)
            for sub in sub_texts:
                records.append(
                    _make_chunk_record(
                        doc_id=doc_id,
                        chunk_index=idx,
                        chunk_type="child",
                        content=sub,
                        parent_id=parent_rec["chunk_id"],
                        section_path=sec_path,
                    )
                )
                idx += 1
    return records


def _split_semantic(
    text: str,
    chunk_size: int = 550,
    semantic_threshold: float = 0.35,
) -> List[str]:
    units = _split_sentences(text)
    if not units:
        return []
    if len(units) == 1:
        return _split_fixed(units[0], chunk_size=chunk_size, chunk_overlap=60)
    if len(units) > MAX_SEMANTIC_UNITS:
        # Cap O(N) embedding & cosine comparisons on extremely fragmented documents
        return _pack_units(units, chunk_size=max(80, int(chunk_size)), chunk_overlap=60, joiner="\n")

    size = max(80, int(chunk_size))
    thresh = max(0.0, min(0.95, float(semantic_threshold)))
    vecs = [_embed_384(u) for u in units]

    chunks: List[str] = []
    cur: List[str] = [units[0]]
    cur_len = len(units[0])
    for i in range(1, len(units)):
        sim = _cosine(vecs[i - 1], vecs[i])
        u = units[i]
        u_len = len(u) + 1
        # Cut on semantic shift OR max chunk size cap
        if (sim < thresh and cur_len >= 40) or (cur_len + u_len > size):
            joined = "\n".join(cur).strip()
            if joined:
                chunks.append(joined)
            cur = [u]
            cur_len = len(u)
        else:
            cur.append(u)
            cur_len += u_len
    if cur:
        joined = "\n".join(cur).strip()
        if joined:
            chunks.append(joined)

    # Guarantee no oversized single sentence chunk remains
    out: List[str] = []
    for ch in chunks:
        if len(ch) > size * 1.5:
            out.extend(_split_fixed(ch, chunk_size=size, chunk_overlap=60))
        else:
            out.append(ch)
    return out


def chunk_document(
    text: str,
    *,
    strategy: str = "hierarchical",
    chunk_size: int = 550,
    chunk_overlap: int = 90,
    semantic_threshold: float = 0.35,
    doc_id: str = "",
    source: str = "",
    clean_first: bool = True,
    input_quality_policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Clean and split a document using the chosen strategy."""
    norm_strategy = str(strategy or "hierarchical").strip().lower()
    if norm_strategy not in VALID_CHUNKING_STRATEGIES:
        raise ValueError(
            f"Unsupported chunking strategy '{strategy}'. Must be one of {VALID_CHUNKING_STRATEGIES}"
        )
    raw_text = str(text or "")
    if len(raw_text) > MAX_DOCUMENT_CHARS:
        raise ValueError(f"Document exceeds maximum allowed length of {MAX_DOCUMENT_CHARS} characters")
    if not (50 <= int(chunk_size) <= 8000):
        raise ValueError("chunk_size must be between 50 and 8000")
    if not (0 <= int(chunk_overlap) <= 2000):
        raise ValueError("chunk_overlap must be between 0 and 2000")
    if not (0.0 <= float(semantic_threshold) <= 0.95):
        raise ValueError("semantic_threshold must be between 0.0 and 0.95")

    eff_doc_id = (doc_id or f"doc-{_sha256_short(raw_text)[:8]}").strip()
    if clean_first:
        q_res = clean_text(str(text or ""), input_quality_policy)
        body = q_res["cleaned_text"]
        iq_meta = {
            "input_quality_score": q_res["input_quality_score"],
            "operations": q_res["operations"],
            "flags": q_res["flags"],
            "chars_before": q_res["chars_before"],
            "chars_after": q_res["chars_after"],
        }
    else:
        body = str(text or "")
        iq_meta = {
            "input_quality_score": 1.0 if body.strip() else 0.0,
            "operations": [],
            "flags": [] if body.strip() else ["LOW_SIGNAL"],
            "chars_before": len(body),
            "chars_after": len(body),
        }

    if not body.strip():
        return {
            "doc_id": eff_doc_id,
            "source": source,
            "strategy": norm_strategy,
            "input_quality": iq_meta,
            "total_chunks": 0,
            "chunks": [],
        }

    if norm_strategy == "hierarchical":
        records = _split_hierarchical(body, doc_id=eff_doc_id, chunk_size=chunk_size, chunk_overlap=chunk_overlap)
    else:
        if norm_strategy == "fixed":
            pieces = _split_fixed(body, chunk_size=chunk_size, chunk_overlap=chunk_overlap)
        elif norm_strategy == "recursive_sentence":
            pieces = _split_recursive_sentence(body, chunk_size=chunk_size, chunk_overlap=chunk_overlap)
        else:
            pieces = _split_semantic(body, chunk_size=chunk_size, semantic_threshold=semantic_threshold)
        records = [
            _make_chunk_record(
                doc_id=eff_doc_id,
                chunk_index=i,
                chunk_type="leaf",
                content=piece,
                parent_id=None,
                section_path="",
            )
            for i, piece in enumerate(pieces)
        ]

    return {
        "doc_id": eff_doc_id,
        "source": source,
        "strategy": norm_strategy,
        "input_quality": iq_meta,
        "total_chunks": len(records),
        "chunks": records,
    }
