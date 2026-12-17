"""
Versioned Prompt Template Renderer & Numbered Source Evidence Card Builder.

Provides safe `{{var}}` placeholder substitution, canonical SHA-256 template
provenance, and deterministic `[1]..[K]` source manifests with per-chunk SHA-256
fingerprints for verifiable citation traceability.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional

_VAR_PATTERN = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
_WHITESPACE_RE = re.compile(r"\s+")


def safe_substitute_vars(text: str, variables: Optional[Dict[str, Any]] = None) -> str:
    """Safely replace `{{var}}` placeholders without Python format-string injection risks."""
    if not text:
        return ""
    var_map = {str(k): str(v) for k, v in (variables or {}).items() if v is not None}

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in var_map:
            return var_map[key]
        # Default sensible enterprise fallbacks for built-in variables
        defaults = {
            "org_name": "Enterprise",
            "audience": "internal_staff",
            "department": "Enterprise Operations",
            "task": "policy evidence synthesis",
        }
        return defaults.get(key, match.group(0))

    return _VAR_PATTERN.sub(_replace, text)


def compute_chunk_sha256(content: str) -> str:
    return hashlib.sha256((content or "").encode("utf-8")).hexdigest()


def build_source_manifest(rag_chunks: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Build deterministic `[1]..[K]` source metadata manifest for surviving authorized RAG chunks."""
    manifest: List[Dict[str, Any]] = []
    for idx, ch in enumerate(rag_chunks or [], start=1):
        content = str(ch.get("content", "") or "")
        compact_excerpt = _WHITESPACE_RE.sub(" ", content).strip()
        if len(compact_excerpt) > 220:
            compact_excerpt = compact_excerpt[:217] + "..."
        doc_id = str(ch.get("doc_id") or f"doc-{idx}")
        source = str(ch.get("source") or doc_id)
        manifest.append(
            {
                "index": idx,
                "citation_id": f"[{idx}]",
                "doc_id": doc_id,
                "source": source,
                "score": round(float(ch.get("score", 1.0)), 4),
                "chunk_sha256": compute_chunk_sha256(content),
                "excerpt": compact_excerpt,
            }
        )
    return manifest


def format_numbered_rag_context(
    manifest: List[Dict[str, Any]],
    rag_chunks: Optional[List[Dict[str, Any]]],
) -> str:
    """Render numbered Source Evidence Cards `[1] (doc_id=... | source=...)` for upstream FM context."""
    blocks: List[str] = []
    for item, ch in zip(manifest, rag_chunks or []):
        blocks.append(
            f"{item['citation_id']} (doc_id={item['doc_id']} | source={item['source']} | sha256={item['chunk_sha256'][:12]})\n"
            f"{str(ch.get('content', '') or '').strip()}"
        )
    return "\n\n".join(blocks)


def render_prompt_template(
    template: Optional[Dict[str, Any]],
    base_system_prompt: str,
    rag_chunks: Optional[List[Dict[str, Any]]] = None,
    variables: Optional[Dict[str, Any]] = None,
    require_citations: bool = False,
    response_schema: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Combine optional versioned template, grounding/citation guardrails, caller system prompt,
    and numbered RAG evidence cards into the final upstream system prompt.
    """
    chunks = list(rag_chunks or [])
    manifest = build_source_manifest(chunks)

    parts: List[str] = []
    tpl_id: Optional[str] = None
    tpl_ver: Optional[str] = None
    tpl_sha: Optional[str] = None
    effective_schema = dict(response_schema or {})

    if template:
        tpl_id = str(template.get("template_id", ""))
        tpl_ver = str(template.get("version", "1.0.0"))
        tpl_sha = str(template.get("sha256", ""))
        rendered_sys = safe_substitute_vars(str(template.get("system_template", "")), variables).strip()
        rendered_ground = safe_substitute_vars(str(template.get("grounding_instructions", "")), variables).strip()
        if rendered_sys:
            parts.append(rendered_sys)
        if rendered_ground:
            parts.append(rendered_ground)
        tpl_schema = template.get("output_schema") or {}
        if tpl_schema and not effective_schema:
            effective_schema = dict(tpl_schema)

    clean_base = (base_system_prompt or "").strip()
    if clean_base:
        parts.append(clean_base)

    if chunks and (require_citations or template):
        parts.append(
            "CITATION REQUIREMENT: Cite supporting facts inline using bracketed source numbers matching AUTHORIZED SOURCES "
            "(for example [1] or [2]). Do not invent source indices or ungrounded numbers."
        )
    elif chunks:
        parts.append(
            "GROUNDING RULE: Base factual statements on AUTHORIZED SOURCES below and avoid unverified numbers or claims."
        )

    if effective_schema.get("required_keys"):
        keys_str = ", ".join(str(k) for k in effective_schema["required_keys"])
        parts.append(f"OUTPUT FORMAT: Return valid JSON containing keys: {keys_str}.")

    if manifest:
        numbered_ctx = format_numbered_rag_context(manifest, chunks)
        parts.append(f"AUTHORIZED SOURCES:\n{numbered_ctx}")

    effective_system = "\n\n".join(p for p in parts if p).strip()
    return {
        "effective_system_prompt": effective_system,
        "source_manifest": manifest,
        "template_id": tpl_id,
        "template_version": tpl_ver,
        "template_sha256": tpl_sha,
        "output_schema": effective_schema,
        "schema_json": json.dumps(effective_schema, sort_keys=True) if effective_schema else "",
    }
