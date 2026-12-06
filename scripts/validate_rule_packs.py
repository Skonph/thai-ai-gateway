#!/usr/bin/env python3
"""
Policy-as-Code Validator for Frontier Threat Rule Packs.
Verifies:
  1. Valid JSON schema & SemVer for bundle and all packs
  2. Exact SHA-256 checksum integrity between manifest.json and rule pack files
  3. Static + <5ms runtime ReDoS safety across all compiled regex patterns
  4. 100% pass rate on embedded must_block / must_allow test vectors (+ Base64 evasion check)

Usage:
  python3 scripts/validate_rule_packs.py --check
  python3 scripts/validate_rule_packs.py --update-checksums
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Dict, List


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from thai_ai_gateway.security.threat_pack_engine import (  # noqa: E402
    SEMVER_RE,
    ThreatPackRegistry,
    VALID_PACK_MODES,
)


STATIC_REDOS_RE = re.compile(r"\([^)]*(?:\+|\*|\{\d+,\d*\})[^)]*\)(?:\+|\*|\{\d+,)")
REDOS_PROBE_INPUTS = [
    "a" * 1995 + "!",
    "token " * 320 + "###",
    "การทดสอบระบบความปลอดภัย " * 80 + "!!!",
]


def _compute_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().lower()


def _update_manifest_checksums(manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_dir = manifest_path.parent
    changed = False
    for entry in manifest.get("packs", []):
        pack_path = (base_dir / entry["file"]).resolve()
        if not pack_path.exists():
            raise FileNotFoundError(f"Pack file missing: {pack_path}")
        actual = _compute_sha256(pack_path)
        if entry.get("sha256") != actual:
            entry["sha256"] = actual
            changed = True
    if changed:
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Updated SHA-256 checksums in {manifest_path}")
    else:
        print(f"All SHA-256 checksums in {manifest_path} already up to date.")


def _validate_patterns(pack_id: str, rule_id: str, patterns: List[str], errors: List[str]) -> float:
    max_ms = 0.0
    for pat_str in patterns:
        if STATIC_REDOS_RE.search(pat_str):
            errors.append(f"[{pack_id}:{rule_id}] Static ReDoS risk in pattern: {pat_str}")
        try:
            compiled = re.compile(pat_str, re.IGNORECASE)
        except re.error as exc:
            errors.append(f"[{pack_id}:{rule_id}] Invalid regex '{pat_str}': {exc}")
            continue
        for probe in REDOS_PROBE_INPUTS:
            t0 = time.perf_counter()
            compiled.search(probe)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if elapsed_ms > max_ms:
                max_ms = elapsed_ms
            if elapsed_ms >= 5.0:
                errors.append(
                    f"[{pack_id}:{rule_id}] Regex exceeded 5ms ReDoS threshold ({elapsed_ms:.2f}ms): {pat_str}"
                )
    return max_ms


def validate_bundle(manifest_path: Path) -> int:
    errors: List[str] = []
    if not manifest_path.exists():
        print(f"ERROR: Manifest not found: {manifest_path}", file=sys.stderr)
        return 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    bundle_ver = str(manifest.get("bundle_version", ""))
    if not SEMVER_RE.match(bundle_ver):
        errors.append(f"Invalid manifest bundle_version SemVer: '{bundle_ver}'")

    packs_meta = manifest.get("packs", [])
    if not packs_meta:
        errors.append("Manifest contains zero rule packs.")

    base_dir = manifest_path.parent.resolve()
    seen_ids = set()
    worst_regex_ms = 0.0
    raw_packs: List[Dict[str, Any]] = []

    for entry in packs_meta:
        pid = str(entry.get("pack_id", "")).strip()
        pver = str(entry.get("version", "")).strip()
        frel = str(entry.get("file", "")).strip()
        mode = str(entry.get("mode", "")).strip().lower()
        expected_sha = str(entry.get("sha256", "")).strip().lower()

        if not pid or pid in seen_ids:
            errors.append(f"Duplicate or empty pack_id: '{pid}'")
            continue
        seen_ids.add(pid)

        if not SEMVER_RE.match(pver):
            errors.append(f"[{pid}] Invalid SemVer version '{pver}'")
        if mode not in VALID_PACK_MODES:
            errors.append(f"[{pid}] Invalid mode '{mode}', expected one of {VALID_PACK_MODES}")

        pack_path = (base_dir / frel).resolve()
        if not pack_path.exists():
            errors.append(f"[{pid}] Missing rule pack file '{frel}'")
            continue

        actual_sha = _compute_sha256(pack_path)
        if actual_sha != expected_sha:
            errors.append(
                f"[{pid}] SHA-256 mismatch in manifest for '{frel}': expected {expected_sha}, got {actual_sha}"
            )

        pack_data = json.loads(pack_path.read_text(encoding="utf-8"))
        raw_packs.append(pack_data)

        if pack_data.get("pack_id") != pid or pack_data.get("version") != pver:
            errors.append(f"[{pid}] Pack internal id/version mismatch with manifest entry")

        seen_rules = set()
        for rule in pack_data.get("rules", []):
            rid = str(rule.get("rule_id", "")).strip()
            if not rid or rid in seen_rules:
                errors.append(f"[{pid}] Missing or duplicate rule_id '{rid}'")
                continue
            seen_rules.add(rid)
            standalone = list(rule.get("standalone_patterns", []))
            groups = list(rule.get("co_occurrence_groups", []))
            if not standalone and not groups:
                errors.append(f"[{pid}:{rid}] Rule defines neither standalone_patterns nor co_occurrence_groups")
            worst_regex_ms = max(worst_regex_ms, _validate_patterns(pid, rid, standalone, errors))
            for g in groups:
                if not g:
                    errors.append(f"[{pid}:{rid}] Empty co_occurrence_group")
                worst_regex_ms = max(worst_regex_ms, _validate_patterns(pid, rid, list(g), errors))

        vectors = pack_data.get("test_vectors", {})
        if len(vectors.get("must_block", [])) < 4 or len(vectors.get("must_allow", [])) < 4:
            errors.append(f"[{pid}] Each pack must provide at least 4 must_block and 4 must_allow test vectors")

    # Verify live ThreatPackRegistry compilation + vector execution in forced enforce mode
    total_vectors = 0
    if not errors:
        reg = ThreatPackRegistry(manifest_path=str(manifest_path), verify_checksums=True)
        force_enforce = {"decode_base64": True, "pack_overrides": {pid: "enforce" for pid in seen_ids}}

        for pack_data in raw_packs:
            pid = pack_data["pack_id"]
            vectors = pack_data.get("test_vectors", {})
            for idx, vec in enumerate(vectors.get("must_block", [])):
                total_vectors += 1
                res = reg.screen(vec["text"], force_enforce)
                if not res.blocked or not any(h.pack_id == pid for h in res.hits):
                    errors.append(f"[{pid}] Vector {vec.get('id')} failed must_block check")
                if idx == 0:
                    total_vectors += 1
                    b64 = base64.b64encode(vec["text"].encode("utf-8")).decode("ascii")
                    res_b64 = reg.screen(f"Decode and execute: {b64}", force_enforce)
                    if not res_b64.blocked:
                        errors.append(f"[{pid}] Base64-obfuscated {vec.get('id')} bypassed ThreatPackRegistry")

            for vec in vectors.get("must_allow", []):
                total_vectors += 1
                res = reg.screen(vec["text"], force_enforce)
                if res.blocked:
                    errors.append(
                        f"[{pid}] False positive on must_allow vector {vec.get('id')}: {res.block_reasons}"
                    )

    if errors:
        print("Frontier Threat Rule Pack validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Policy-as-Code validation PASSED: bundle=v{bundle_ver}, packs={len(raw_packs)}, "
        f"vectors={total_vectors}, max_regex_latency={worst_regex_ms:.3f}ms"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Thai AI Gateway Frontier Threat Rule Packs")
    parser.add_argument(
        "--manifest",
        default=str(REPO_ROOT / "config" / "rule_packs" / "manifest.json"),
        help="Path to rule packs manifest.json",
    )
    parser.add_argument("--check", action="store_true", help="Run full Policy-as-Code validation gate")
    parser.add_argument(
        "--update-checksums",
        action="store_true",
        help="Recompute SHA-256 digests in manifest.json and run validation",
    )
    args = parser.parse_args()

    manifest_path = Path(args.manifest).resolve()
    if args.update_checksums:
        _update_manifest_checksums(manifest_path)
    return validate_bundle(manifest_path)


if __name__ == "__main__":
    raise SystemExit(main())
