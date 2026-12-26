#!/usr/bin/env python3
"""
DevSecOps Canary Rollout Verifier for Versioned Frontier Policy Bundle Tarballs.

Verifies a packaged tarball bundle end-to-end inside an isolated in-memory
GatewayPipeline before promoting to production:
  1. Verifies tarball SHA-256 against SHA256SUMS (when supplied)
  2. Safely extracts tarball into temp dir (rejects tar-slip / symlinks / absolute paths)
  3. Loads ThreatPackRegistry with strict manifest SHA-256 verification
  4. Phase 1 (Canary Shadow Mode): overrides every pack to 'shadow' and verifies
     all embedded must_block vectors emit SHADOW_THREAT_HIT warnings with ZERO blocks,
     while must_allow vectors emit ZERO shadow hits
  5. Phase 2 (Hot-Reload & Enforce Promotion): runs ThreatPackRegistry.reload(),
     switches every pack to 'enforce', and verifies 100% must_block rejection,
     0% must_allow false positives, and intact CCA Sec. 26 SHA-256 audit chain
     containing policy_bundle_version & policy_bundle_sha256 provenance

Usage:
  PYTHONPATH=src python3 scripts/canary_rollout_check.py \
      --tarball dist/thai-ai-gateway-policy-bundle-v1.0.0.tar.gz \
      --checksums dist/SHA256SUMS \
      --report-out dist/canary-verification-v1.0.0.json
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath
import sys
import tarfile
import tempfile
from typing import Any, Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from thai_ai_gateway.pipeline import GatewayPipeline  # noqa: E402
from thai_ai_gateway.routing.providers import ProviderResult  # noqa: E402
from thai_ai_gateway.security.threat_pack_engine import ThreatPackRegistry  # noqa: E402
from thai_ai_gateway.storage.sqlite_store import SqliteGatewayStore  # noqa: E402


class CanaryVerificationError(RuntimeError):
    """Raised when tarball safety, checksum verification, or canary assertions fail."""


def verify_tarball_checksum(tarball_path: Path, checksums_path: Path) -> str:
    expected_sha: Optional[str] = None
    target_name = tarball_path.name
    for line in checksums_path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and Path(parts[-1].lstrip("*")).name == target_name:
            expected_sha = parts[0].lower()
            break
    if not expected_sha:
        raise CanaryVerificationError(f"No SHA256SUMS entry found for '{target_name}' in {checksums_path}")
    actual_sha = hashlib.sha256(tarball_path.read_bytes()).hexdigest().lower()
    if actual_sha != expected_sha:
        raise CanaryVerificationError(
            f"Tarball SHA-256 mismatch for '{target_name}': expected {expected_sha}, got {actual_sha}"
        )
    return actual_sha


def safe_extract_tarball(tarball_path: Path, dest_dir: Path) -> Path:
    """Safely unpack tarball preventing path traversal, absolute paths, and symlink attacks."""
    dest_resolved = dest_dir.resolve()
    with tarfile.open(tarball_path, "r:gz") as tf:
        members = tf.getmembers()
        if not members:
            raise CanaryVerificationError(f"Tarball is empty: {tarball_path}")
        for m in members:
            posix = PurePosixPath(m.name)
            if posix.is_absolute() or ".." in posix.parts:
                raise CanaryVerificationError(f"Unsafe path traversal entry in tarball: '{m.name}'")
            if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo():
                raise CanaryVerificationError(f"Unsafe special/link entry in tarball: '{m.name}'")
            target = (dest_resolved / posix).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise CanaryVerificationError(f"Tarball member escapes destination directory: '{m.name}'")
        if sys.version_info >= (3, 12):
            tf.extractall(path=dest_resolved, members=members, filter="data")
        else:
            tf.extractall(path=dest_resolved, members=members)

    manifest_candidates = list(dest_resolved.rglob("manifest.json"))
    if len(manifest_candidates) != 1:
        raise CanaryVerificationError(
            f"Expected exactly 1 manifest.json in extracted bundle, found {len(manifest_candidates)}"
        )
    return manifest_candidates[0]


def run_canary_verification(
    tarball_path: Path,
    checksums_path: Optional[Path] = None,
) -> Dict[str, Any]:
    tarball_sha256 = (
        verify_tarball_checksum(tarball_path, checksums_path)
        if checksums_path is not None
        else hashlib.sha256(tarball_path.read_bytes()).hexdigest().lower()
    )

    with tempfile.TemporaryDirectory() as tmp:
        manifest_path = safe_extract_tarball(tarball_path, Path(tmp))
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        base_dir = manifest_path.parent

        vectors: List[Dict[str, str]] = []
        pack_ids: List[str] = []
        for entry in manifest.get("packs", []):
            pid = str(entry["pack_id"])
            pack_ids.append(pid)
            pack_json = json.loads((base_dir / entry["file"]).read_text(encoding="utf-8"))
            vec_block = pack_json.get("test_vectors", {})
            for v in vec_block.get("must_block", []):
                vectors.append(
                    {
                        "id": str(v["id"]),
                        "pack_id": pid,
                        "statute": str(entry.get("statute") or pack_json["statute"]),
                        "expect": "block",
                        "text": str(v["text"]),
                    }
                )
            for v in vec_block.get("must_allow", []):
                vectors.append(
                    {
                        "id": str(v["id"]),
                        "pack_id": pid,
                        "statute": str(entry.get("statute") or pack_json["statute"]),
                        "expect": "allow",
                        "text": str(v["text"]),
                    }
                )

        if not vectors:
            raise CanaryVerificationError("Extracted policy bundle contains zero test vectors")

        registry = ThreatPackRegistry(manifest_path=str(manifest_path), verify_checksums=True)
        store = SqliteGatewayStore(":memory:", seed_defaults=True)

        def canary_provider(messages: List[Dict[str, str]], system_prompt: str, model: str, tier: str) -> ProviderResult:
            return ProviderResult(
                answer="Canary clean completion",
                provider="CanaryDryRunProvider",
                model=model,
                tier=tier,
                residency="AWS ap-southeast-7",
                prompt_tokens=16,
                completion_tokens=8,
                is_live=True,
            )

        try:
            pipeline = GatewayPipeline(store=store, provider_invoker=canary_provider, threat_packs=registry)
            vkey = pipeline.broker.issue_virtual_key("bob@corp.th", label="Canary Verifier")["virtual_key"]
            pol = store.get_policy("threat_packs_policy")
            pol["manifest_path"] = str(manifest_path)
            pol["verify_checksums"] = True

            # Phase 1: Canary Shadow Mode (must log SHADOW_THREAT_HIT without enforcing any threat-pack block)
            pol["pack_overrides"] = {pid: "shadow" for pid in pack_ids}
            store.set_policy("threat_packs_policy", pol)
            pack_statutes = {str(e.get("statute", "")) for e in manifest.get("packs", [])}

            shadow_pack_blocks = 0
            shadow_hits_expected = 0
            shadow_false_positives = 0
            for vec in vectors:
                res = pipeline.process_chat(
                    authorization_header=f"Bearer {vkey}",
                    messages=[{"role": "user", "content": vec["text"]}],
                    cache_control="no-cache",
                )
                gov = res["governance"]
                act = gov["action"]
                warnings = gov.get("warnings", [])
                bundle_hits = gov.get("policy_bundle", {}).get("hits", [])
                statutes = gov.get("statutes_triggered", [])
                has_shadow_hit = any(w.startswith(f"SHADOW_THREAT_HIT:{vec['pack_id']}@") for w in warnings)

                # Shadow mode must never emit a blocking hit or pack statute
                if any(h.get("action") == "block" for h in bundle_hits) or any(st in pack_statutes for st in statutes):
                    shadow_pack_blocks += 1
                    raise CanaryVerificationError(
                        f"Shadow canary enforced block on vector {vec['id']} ({act}, statutes={statutes})"
                    )
                if vec["expect"] == "block":
                    if not has_shadow_hit:
                        raise CanaryVerificationError(
                            f"Shadow canary missed must_block vector {vec['id']} (warnings={warnings})"
                        )
                    shadow_hits_expected += 1
                else:
                    if act != "ALLOWED" or any(w.startswith("SHADOW_THREAT_HIT:") for w in warnings):
                        shadow_false_positives += 1
                        raise CanaryVerificationError(
                            f"Shadow canary false positive on must_allow vector {vec['id']}: action={act}, warnings={warnings}"
                        )

            # Phase 2: Hot-Reload & Enforce Promotion
            reloaded = pipeline.threat_packs.reload(manifest_path=str(manifest_path), verify_checksums=True)
            pol["pack_overrides"] = {pid: "enforce" for pid in pack_ids}
            store.set_policy("threat_packs_policy", pol)

            enforce_blocks = 0
            enforce_false_positives = 0
            for vec in vectors:
                res = pipeline.process_chat(
                    authorization_header=f"Bearer {vkey}",
                    messages=[{"role": "user", "content": vec["text"]}],
                    cache_control="no-cache",
                )
                gov = res["governance"]
                if vec["expect"] == "block":
                    if gov["action"] != "BLOCKED_COMPLIANCE" or vec["statute"] not in gov["statutes_triggered"]:
                        raise CanaryVerificationError(
                            f"Enforce canary failed to block {vec['id']}: action={gov['action']}, statutes={gov['statutes_triggered']}"
                        )
                    if gov.get("policy_bundle", {}).get("version") != registry.bundle_version:
                        raise CanaryVerificationError(
                            f"Policy bundle version missing in governance response for {vec['id']}"
                        )
                    enforce_blocks += 1
                else:
                    if gov["action"] != "ALLOWED":
                        enforce_false_positives += 1
                        raise CanaryVerificationError(
                            f"Enforce canary false positive on {vec['id']}: {gov['action']}"
                        )

            chain = pipeline.audit.verify_chain(limit=5000)
            if not chain.get("valid", False):
                raise CanaryVerificationError(f"Audit SHA-256 chain verification failed: {chain}")

            logs = store.list_traffic_logs(limit=20)
            if not any((row.get("metadata") or {}).get("policy_bundle_sha256") == registry.bundle_sha256 for row in logs):
                raise CanaryVerificationError("Audit traffic_logs missing policy_bundle_sha256 provenance metadata")

            must_block_total = sum(1 for v in vectors if v["expect"] == "block")
            must_allow_total = sum(1 for v in vectors if v["expect"] == "allow")
            return {
                "verified_at_utc": datetime.now(timezone.utc).isoformat(),
                "status": "PASS",
                "tarball": tarball_path.name,
                "tarball_sha256": tarball_sha256,
                "bundle_version": registry.bundle_version,
                "bundle_sha256": registry.bundle_sha256,
                "packs_verified": reloaded["packs"],
                "phase1_shadow_canary": {
                    "pack_blocks_observed": shadow_pack_blocks,
                    "must_block_shadow_hits": shadow_hits_expected,
                    "must_block_total": must_block_total,
                    "must_allow_shadow_false_positives": shadow_false_positives,
                    "must_allow_total": must_allow_total,
                },
                "phase2_enforce_promotion": {
                    "hot_reload_verified": True,
                    "must_block_enforced": enforce_blocks,
                    "must_block_total": must_block_total,
                    "must_allow_false_positives": enforce_false_positives,
                    "must_allow_total": must_allow_total,
                    "audit_chain_valid": True,
                    "audit_records_verified": int(chain.get("checked_records", 0)),
                },
            }
        finally:
            store.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Canary rollout verifier for Frontier Threat Policy Bundles")
    parser.add_argument("--tarball", required=True, help="Path to thai-ai-gateway-policy-bundle-*.tar.gz")
    parser.add_argument("--checksums", default=None, help="Optional SHA256SUMS file to validate tarball digest")
    parser.add_argument("--report-out", default=None, help="Optional JSON output path for canary report")
    args = parser.parse_args()

    tar_path = Path(args.tarball).resolve()
    sums_path = Path(args.checksums).resolve() if args.checksums else None
    try:
        report = run_canary_verification(tar_path, sums_path)
    except Exception as exc:
        print(f"Canary rollout verification FAILED: {exc}", file=sys.stderr)
        return 1

    if args.report_out:
        out_p = Path(args.report_out).resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    p1 = report["phase1_shadow_canary"]
    p2 = report["phase2_enforce_promotion"]
    print(
        f"Canary verification PASSED: bundle=v{report['bundle_version']} | "
        f"shadow_hits={p1['must_block_shadow_hits']}/{p1['must_block_total']} (0 blocks, 0 FP) | "
        f"enforce={p2['must_block_enforced']}/{p2['must_block_total']} (0 FP, audit_chain={p2['audit_chain_valid']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
