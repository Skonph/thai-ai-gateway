"""Pre-Client Response Quality Engine: Versioned Prompt Templates, Traceable Citations & Grounding Gate."""

from .grounding import (
    auto_attribute_inline_citations,
    build_abstention_response,
    build_extractive_cited_fallback,
    strip_fabricated_citations,
    verify_response_grounding,
)
from .prompt_templates import (
    build_source_manifest,
    format_numbered_rag_context,
    render_prompt_template,
    safe_substitute_vars,
)
from .quality_gate import QualityGate

__all__ = [
    "QualityGate",
    "auto_attribute_inline_citations",
    "build_abstention_response",
    "build_extractive_cited_fallback",
    "build_source_manifest",
    "format_numbered_rag_context",
    "render_prompt_template",
    "safe_substitute_vars",
    "strip_fabricated_citations",
    "verify_response_grounding",
]
