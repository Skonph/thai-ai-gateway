"""
Pre-Client Response Quality Gate & Self-Healing Enforcer.

Evaluates every model response *after* security/PDPA output filtering and *before*
returning to the client:
  - Enforces groundedness, numeric fidelity, fabricated-citation removal, and JSON schema rules
  - Performs 1x targeted Auto-Repair retry when FM output fails grounding/citations/schema
  - Falls back deterministically to `extractive_cited` or `abstain` if retry still fails
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from .grounding import (
    auto_attribute_inline_citations,
    build_abstention_response,
    build_extractive_cited_fallback,
    build_verified_sources_footer,
    strip_fabricated_citations,
    verify_response_grounding,
)


class QualityGate:
    """Enforces pre-client grounding, citation traceability, and schema contracts."""

    @staticmethod
    def _collect_failures(
        metrics: Dict[str, Any],
        has_rag: bool,
        policy: Dict[str, Any],
        require_citations: bool,
    ) -> List[str]:
        issues: List[str] = []
        if metrics["invalid_citations"]:
            issues.append(f"FABRICATED_CITATIONS:{metrics['invalid_citations']}")
        if not metrics["schema_valid"]:
            issues.append(f"SCHEMA_MISSING_KEYS:{metrics['missing_schema_keys']}")
        if has_rag:
            min_g = float(policy.get("min_groundedness_score", 0.65))
            min_c = float(policy.get("min_citation_coverage", 0.50))
            min_n = float(policy.get("min_numeric_fidelity", 0.80))
            if metrics["groundedness_score"] < min_g:
                issues.append(f"LOW_GROUNDEDNESS:{metrics['groundedness_score']}<{min_g}")
            if policy.get("check_numeric_fidelity", True) and metrics["numeric_fidelity"] < min_n:
                issues.append(
                    f"UNVERIFIED_NUMBERS:{metrics['unverified_numbers']}({metrics['numeric_fidelity']}<{min_n})"
                )
            if require_citations and metrics["citation_coverage"] < min_c:
                issues.append(f"LOW_CITATION_COVERAGE:{metrics['citation_coverage']}<{min_c}")
        return issues

    def evaluate_and_enforce(
        self,
        answer: str,
        query: str,
        source_manifest: Optional[List[Dict[str, Any]]],
        rag_chunks: Optional[List[Dict[str, Any]]],
        policy: Optional[Dict[str, Any]] = None,
        mode_override: Optional[str] = None,
        require_citations: bool = False,
        response_schema: Optional[Dict[str, Any]] = None,
        can_repair: bool = False,
        repair_fn: Optional[Callable[[str], Optional[str]]] = None,
    ) -> Dict[str, Any]:
        pol = dict(policy or {})
        enabled = bool(pol.get("enabled", True))
        mode = str(mode_override or pol.get("default_mode", "enforce")).strip().lower()
        if not enabled or mode == "disabled":
            metrics = verify_response_grounding(
                answer=answer,
                source_manifest=source_manifest,
                rag_chunks=rag_chunks,
                query=query,
                response_schema=response_schema,
            )
            return {
                "answer": answer,
                "verdict": "SKIPPED",
                "mode": "disabled",
                "issues": [],
                "repair_attempts": 0,
                **metrics,
            }

        manifest = list(source_manifest or [])
        chunks = list(rag_chunks or [])
        has_rag = len(chunks) > 0
        current_ans = answer or ""
        stripped_fabricated = False
        attributed = False
        repair_attempts = 0

        # 1. Initial evaluation
        metrics = verify_response_grounding(
            answer=current_ans,
            source_manifest=manifest,
            rag_chunks=chunks,
            query=query,
            response_schema=response_schema,
        )

        # Strip out-of-range/hallucinated `[9]` markers when enabled
        if pol.get("strip_invalid_citations", True) and metrics["invalid_citations"]:
            current_ans, stripped_fabricated = strip_fabricated_citations(current_ans, max_index=len(manifest))
            metrics = verify_response_grounding(
                answer=current_ans,
                source_manifest=manifest,
                rag_chunks=chunks,
                query=query,
                response_schema=response_schema,
            )

        # Auto-attribute `[1]` inline citations onto supported factual lines when missing
        if has_rag and pol.get("auto_attribute_citations", True) and not (response_schema or {}).get("required_keys"):
            if require_citations or metrics["valid_citation_indices"] or metrics["groundedness_score"] >= 0.45:
                attributed_ans, attr_changed = auto_attribute_inline_citations(current_ans, chunks)
                if attr_changed:
                    current_ans = attributed_ans
                    attributed = True
                    metrics = verify_response_grounding(
                        answer=current_ans,
                        source_manifest=manifest,
                        rag_chunks=chunks,
                        query=query,
                        response_schema=response_schema,
                    )

        issues = self._collect_failures(metrics, has_rag=has_rag, policy=pol, require_citations=require_citations)

        if not issues:
            verdict = "REPAIRED_ATTRIBUTION" if (stripped_fabricated or attributed) else "PASS"
            if (
                has_rag
                and not (response_schema or {}).get("required_keys")
                and (pol.get("append_verified_sources_footer", False) or require_citations)
            ):
                footer = build_verified_sources_footer(metrics["citations"])
                if footer and "Sources:" not in current_ans:
                    current_ans = current_ans.rstrip() + "\n" + footer
            return {
                "answer": current_ans,
                "verdict": verdict,
                "mode": mode,
                "issues": [],
                "repair_attempts": 0,
                **metrics,
            }

        # Non-blocking annotate mode
        if mode != "enforce":
            return {
                "answer": current_ans,
                "verdict": "WARN_ANNOTATED",
                "mode": mode,
                "issues": issues,
                "repair_attempts": 0,
                **metrics,
            }

        # 2. Enforce mode: try targeted 1x Auto-Repair retry when allowed
        max_repairs = max(0, int(pol.get("max_repair_attempts", 1)))
        if can_repair and repair_fn is not None and pol.get("auto_repair_on_fail", True) and max_repairs >= 1:
            repair_attempts = 1
            repair_hint = (
                "QUALITY REPAIR INSTRUCTION: Your previous answer failed pre-client verification "
                f"({'; '.join(issues)}). Rewrite strictly using ONLY facts and exact numbers from AUTHORIZED SOURCES"
                + (" with inline [1], [2] citations" if has_rag else "")
                + (" and valid JSON matching required keys." if (response_schema or {}).get("required_keys") else ".")
            )
            repaired_candidate = repair_fn(repair_hint)
            if repaired_candidate:
                if pol.get("strip_invalid_citations", True):
                    repaired_candidate, _ = strip_fabricated_citations(repaired_candidate, max_index=len(manifest))
                if has_rag and pol.get("auto_attribute_citations", True) and not (response_schema or {}).get("required_keys"):
                    repaired_candidate, _ = auto_attribute_inline_citations(repaired_candidate, chunks)
                rep_metrics = verify_response_grounding(
                    answer=repaired_candidate,
                    source_manifest=manifest,
                    rag_chunks=chunks,
                    query=query,
                    response_schema=response_schema,
                )
                rep_issues = self._collect_failures(
                    rep_metrics, has_rag=has_rag, policy=pol, require_citations=require_citations
                )
                if not rep_issues:
                    final_rep = repaired_candidate
                    if (
                        has_rag
                        and not (response_schema or {}).get("required_keys")
                        and (pol.get("append_verified_sources_footer", False) or require_citations)
                    ):
                        footer = build_verified_sources_footer(rep_metrics["citations"])
                        if footer and "Sources:" not in final_rep:
                            final_rep = final_rep.rstrip() + "\n" + footer
                    return {
                        "answer": final_rep,
                        "verdict": "REPAIRED",
                        "mode": mode,
                        "issues": [],
                        "repair_attempts": repair_attempts,
                        **rep_metrics,
                    }
                metrics = rep_metrics
                issues = rep_issues
                current_ans = repaired_candidate

        # 3. Deterministic Fallback when grounding/citations still fail in enforce mode
        if has_rag:
            strategy = str(pol.get("fallback_strategy", "extractive_cited")).strip().lower()
            if strategy == "abstain":
                fb_ans = build_abstention_response()
                verdict = "ABSTAINED"
            else:
                fb_ans = build_extractive_cited_fallback(
                    query=query,
                    source_manifest=manifest,
                    rag_chunks=chunks,
                    include_footer=bool(pol.get("append_verified_sources_footer", False) or require_citations),
                )
                verdict = "FALLBACK_GROUNDED"

            fb_metrics = verify_response_grounding(
                answer=fb_ans,
                source_manifest=manifest,
                rag_chunks=chunks,
                query=query,
                response_schema=None if (response_schema or {}).get("required_keys") else response_schema,
            )
            return {
                "answer": fb_ans,
                "verdict": verdict,
                "mode": mode,
                "issues": issues,
                "repair_attempts": repair_attempts,
                **fb_metrics,
            }

        # Schema-only failure with no RAG chunks
        return {
            "answer": current_ans,
            "verdict": "WARN_ANNOTATED",
            "mode": mode,
            "issues": issues,
            "repair_attempts": repair_attempts,
            **metrics,
        }
