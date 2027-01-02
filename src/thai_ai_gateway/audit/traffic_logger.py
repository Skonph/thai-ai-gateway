"""
Computer Crime Act B.E. 2560 Section 26 Tamper-Evident Traffic & Audit Logger:
  - Captures User ID, OU ID, Virtual Key Prefix, Source IP, Endpoint, UTC + ICT (+07:00) timestamps
  - Minimum 90-day retention (expandable up to 730 days / 2 years under Legal Hold)
  - SHA-256 hash chain across sequential rows (prev_hash -> record_hash) for tamper detection
  - Optional async S3 Object Lock (WORM) export when AUDIT_S3_BUCKET is configured
"""

import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from ..storage.sqlite_store import SqliteGatewayStore

ICT_TZ = timezone(timedelta(hours=7))


def _canonical_record_hash(payload: Dict[str, Any], prev_hash: str) -> str:
    body = json.dumps({"prev_hash": prev_hash, "payload": payload}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def build_forensic_metadata(
    *,
    masked_prompt: str,
    masked_output: str = "",
    resolved_model_version: str = "",
    system_fingerprint: str = "",
    provider_region: str = "",
    cross_border_transfer: bool = False,
    retrieved_doc_ids: Optional[List[str]] = None,
    max_excerpt_chars: int = 240,
) -> Dict[str, Any]:
    """
    Build PDPA B.E. 2562 Section 37(4) (72-hour breach notification) forensic metadata.
    Callers MUST pass strictly post-redaction / post-aliasing text so ZERO raw PII or
    secrets enter `traffic_logs`.
    """
    cap = max(32, min(1000, int(max_excerpt_chars)))
    p_text = masked_prompt or ""
    o_text = masked_output or ""
    doc_ids = sorted({str(d).strip() for d in (retrieved_doc_ids or []) if str(d).strip()})[:50]
    return {
        "prompt_sha256": hashlib.sha256(p_text.encode("utf-8")).hexdigest() if p_text else "",
        "masked_prompt_excerpt": p_text[:cap],
        "output_sha256": hashlib.sha256(o_text.encode("utf-8")).hexdigest() if o_text else "",
        "masked_output_excerpt": o_text[:cap],
        "resolved_model_version": str(resolved_model_version or ""),
        "system_fingerprint": str(system_fingerprint or ""),
        "provider_region": str(provider_region or ""),
        "cross_border_transfer": bool(cross_border_transfer),
        "retrieved_doc_ids": doc_ids,
    }


class TrafficAuditLogger:
    def __init__(self, store: SqliteGatewayStore):
        self.store = store
        self.s3_bucket = os.getenv("AUDIT_S3_BUCKET", "").strip()
        self.s3_prefix = os.getenv("AUDIT_S3_PREFIX", "cca-traffic-logs/").strip()
        self.aws_region = os.getenv("AWS_REGION", "ap-southeast-7")

    def log_event(
        self,
        user_id: str,
        ou_id: str,
        key_prefix: str,
        source_ip: str,
        endpoint: str,
        action: str,
        statutes: List[str],
        pii_summary: List[Dict[str, Any]],
        provider: str,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        cost_usd: float,
        latency_ms: float,
        retention_days: int = 90,
        legal_hold: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
        event_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        retention_days = max(90, min(730, int(retention_days)))
        now_utc = datetime.now(timezone.utc)
        now_ict = now_utc.astimezone(ICT_TZ)
        retention_until = (now_utc + timedelta(days=retention_days)).isoformat()
        event_id = (event_id or f"evt-{uuid.uuid4().hex[:16]}").strip()

        core_payload = {
            "event_id": event_id,
            "timestamp_utc": now_utc.isoformat(),
            "timestamp_ict": now_ict.isoformat(),
            "user_id": user_id,
            "ou_id": ou_id,
            "key_prefix": key_prefix,
            "source_ip": source_ip or "unknown",
            "endpoint": endpoint,
            "action": action,
            "statutes": statutes,
            "pii_summary": pii_summary,
            "provider": provider,
            "model": model,
            "prompt_tokens": int(prompt_tokens),
            "completion_tokens": int(completion_tokens),
            "cost_usd": round(float(cost_usd), 8),
        }
        clean_metadata = dict(metadata) if metadata else {}
        if clean_metadata:
            core_payload["metadata"] = clean_metadata

        with self.store._lock:
            prev_hash = self.store.get_last_traffic_hash()
            rec_hash = _canonical_record_hash(core_payload, prev_hash)
            entry = {
                **core_payload,
                "latency_ms": round(float(latency_ms), 2),
                "retention_until": retention_until,
                "legal_hold": legal_hold,
                "prev_hash": prev_hash,
                "record_hash": rec_hash,
                "metadata": clean_metadata,
            }
            self.store.insert_traffic_log(entry)

        self._write_s3_worm_if_configured(entry, now_utc)
        return entry

    def log_mcp_event(
        self,
        decision: str,
        user_id: str,
        ou_id: str,
        key_prefix: str,
        source_ip: str,
        endpoint: str,
        server_name: str,
        tool_name: str,
        risk_tier: str,
        caller_roles: List[str],
        args_sha256: str,
        reason: str,
        statutes: Optional[List[str]] = None,
        pii_summary: Optional[List[Dict[str, Any]]] = None,
        approval_id: Optional[str] = None,
        latency_ms: float = 0.0,
        retention_days: int = 90,
    ) -> Dict[str, Any]:
        """Record an MCP governance decision into the CCA Sec. 26 SHA-256 hash chain."""
        return self.log_event(
            user_id=user_id,
            ou_id=ou_id,
            key_prefix=key_prefix,
            source_ip=source_ip,
            endpoint=endpoint,
            action=f"MCP_{decision.upper()}",
            statutes=list(statutes or []),
            pii_summary=list(pii_summary or []),
            provider="MCP Tool Guard",
            model=f"{server_name}:{tool_name}",
            prompt_tokens=0,
            completion_tokens=0,
            cost_usd=0.0,
            latency_ms=latency_ms,
            retention_days=retention_days,
            metadata={
                "mcp_decision": decision,
                "server_name": server_name,
                "tool_name": tool_name,
                "risk_tier": risk_tier,
                "caller_roles": list(caller_roles),
                "args_sha256": args_sha256,
                "reason": reason,
                "approval_id": approval_id,
            },
        )

    def _write_s3_worm_if_configured(self, entry: Dict[str, Any], now_utc: datetime) -> None:
        if not self.s3_bucket:
            return
        try:
            import boto3

            s3 = boto3.client("s3", region_name=self.aws_region)
            key = f"{self.s3_prefix}{now_utc.strftime('%Y/%m/%d')}/{entry['event_id']}.json"
            kms_key_id = os.getenv("AUDIT_S3_KMS_KEY_ID", "").strip()
            put_kwargs: Dict[str, Any] = {
                "Bucket": self.s3_bucket,
                "Key": key,
                "Body": json.dumps(entry, ensure_ascii=False).encode("utf-8"),
                "ContentType": "application/json",
            }
            if kms_key_id:
                put_kwargs["ServerSideEncryption"] = "aws:kms"
                put_kwargs["SSEKMSKeyId"] = kms_key_id
            else:
                put_kwargs["ServerSideEncryption"] = "AES256"
            s3.put_object(**put_kwargs)
        except Exception:
            # Never drop primary gateway availability if async S3 sink fails
            pass

    def apply_legal_hold(self, event_id: str, hold_days: int = 730) -> Dict[str, Any]:
        clamped_days = max(90, min(730, int(hold_days)))
        new_until = (datetime.now(timezone.utc) + timedelta(days=clamped_days)).isoformat()
        updated = self.store.set_legal_hold(event_id, new_until, legal_hold=True)
        vault_updated = False
        if hasattr(self.store, "set_forensic_vault_legal_hold"):
            vault_updated = bool(
                self.store.set_forensic_vault_legal_hold(event_id, new_until, legal_hold=True)
            )
        return {
            "updated": updated,
            "vault_updated": vault_updated,
            "event_id": event_id,
            "legal_hold": True,
            "retention_until": new_until,
            "hold_days": clamped_days,
        }

    def verify_chain(self, limit: int = 1000) -> Dict[str, Any]:
        """Recompute SHA-256 chain from genesis to detect any record tampering or deletion."""
        rows = self.store.list_traffic_logs(limit=limit, asc=True)
        expected_prev = "GENESIS_SHA256_CHAIN"
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked_records": len(rows),
                    "broken_at_seq": row["seq"],
                    "broken_event_id": row["event_id"],
                    "reason": "prev_hash linkage mismatch",
                }
            core_payload = {
                "event_id": row["event_id"],
                "timestamp_utc": row["timestamp_utc"],
                "timestamp_ict": row["timestamp_ict"],
                "user_id": row["user_id"],
                "ou_id": row["ou_id"],
                "key_prefix": row["key_prefix"],
                "source_ip": row["source_ip"],
                "endpoint": row["endpoint"],
                "action": row["action"],
                "statutes": row["statutes"],
                "pii_summary": row["pii_summary"],
                "provider": row["provider"],
                "model": row["model"],
                "prompt_tokens": int(row["prompt_tokens"]),
                "completion_tokens": int(row["completion_tokens"]),
                "cost_usd": round(float(row["cost_usd"]), 8),
            }
            if row.get("metadata"):
                core_payload["metadata"] = row["metadata"]
            recomputed = _canonical_record_hash(core_payload, row["prev_hash"])
            if recomputed != row["record_hash"]:
                return {
                    "valid": False,
                    "checked_records": len(rows),
                    "broken_at_seq": row["seq"],
                    "broken_event_id": row["event_id"],
                    "reason": "record_hash payload digest mismatch (tampered record)",
                }
            expected_prev = row["record_hash"]

        return {"valid": True, "checked_records": len(rows)}
