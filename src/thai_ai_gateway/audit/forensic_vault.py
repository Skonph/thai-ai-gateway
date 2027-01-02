"""
Encrypted Forensic Payload Vault (AES-256-GCM / AWS KMS Envelope Encryption).

Stores strictly post-redaction / post-aliasing prompt & output payloads for PDPA
B.E. 2562 Section 37(4) (72-hour breach notification) investigations with TTL
(90–730 days) and Legal Hold freeze support.

Fail-closed by design: when `FORENSIC_VAULT_ENABLED=true`, startup raises
`ForensicVaultConfigError` if `cryptography` is missing or neither a valid
32-byte `FORENSIC_MASTER_KEY` nor `FORENSIC_KMS_KEY_ID` is configured.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from typing import Any, Dict, Optional

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

    HAS_CRYPTOGRAPHY = True
except ImportError:
    AESGCM = None  # type: ignore
    HAS_CRYPTOGRAPHY = False


class ForensicVaultConfigError(RuntimeError):
    """Raised when FORENSIC_VAULT_ENABLED=true without valid encryption key material or library."""


def _parse_master_key(raw: str) -> bytes:
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ForensicVaultConfigError("FORENSIC_MASTER_KEY is empty")
    # Accept 64-char hex or base64-encoded 32-byte key
    if len(cleaned) == 64:
        try:
            key = bytes.fromhex(cleaned)
            if len(key) == 32:
                return key
        except ValueError:
            pass
    try:
        key = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ForensicVaultConfigError(
            "FORENSIC_MASTER_KEY must be a valid 32-byte base64 or 64-char hex string"
        ) from exc
    if len(key) != 32:
        raise ForensicVaultConfigError(
            f"FORENSIC_MASTER_KEY must decode to exactly 32 bytes (got {len(key)})"
        )
    return key


def _vault_aad(event_id: str, ou_id: str, user_id: str) -> str:
    """Bind ciphertext integrity to event_id, ou_id, and user_id (TGW-170-04)."""
    return f"{event_id}|{ou_id}|{user_id}"


class ForensicVault:
    def __init__(
        self,
        *,
        enabled: Optional[bool] = None,
        master_key: Optional[str] = None,
        kms_key_id: Optional[str] = None,
        aws_region: Optional[str] = None,
    ):
        env_enabled = os.getenv("FORENSIC_VAULT_ENABLED", "false").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        self.enabled = env_enabled if enabled is None else bool(enabled)
        self.kms_key_id = (
            os.getenv("FORENSIC_KMS_KEY_ID", "").strip()
            if kms_key_id is None
            else str(kms_key_id).strip()
        )
        self.aws_region = (
            os.getenv("AWS_REGION", "ap-southeast-7").strip()
            if aws_region is None
            else str(aws_region).strip()
        )
        raw_mk = (
            os.getenv("FORENSIC_MASTER_KEY", "")
            if master_key is None
            else str(master_key)
        )
        self._master_key: Optional[bytes] = None
        self.key_id: str = ""

        if self.enabled:
            if not HAS_CRYPTOGRAPHY or AESGCM is None:
                raise ForensicVaultConfigError(
                    "FORENSIC_VAULT_ENABLED=true requires the 'cryptography' package. "
                    "Install with: pip install 'thai-ai-gateway[crypto]'"
                )
            if self.kms_key_id:
                self.key_id = self.kms_key_id
            elif raw_mk.strip():
                self._master_key = _parse_master_key(raw_mk)
                self.key_id = "local-master-aes256gcm-v1"
            else:
                raise ForensicVaultConfigError(
                    "FORENSIC_VAULT_ENABLED=true requires either a 32-byte FORENSIC_MASTER_KEY "
                    "or FORENSIC_KMS_KEY_ID (fail-closed: refusing plaintext fallback)"
                )

    def _generate_dek(self) -> tuple[bytes, str]:
        if self.kms_key_id:
            import boto3

            kms = boto3.client("kms", region_name=self.aws_region)
            resp = kms.generate_data_key(KeyId=self.kms_key_id, KeySpec="AES_256")
            dek = bytes(resp["Plaintext"])
            enc_dek_b64 = base64.b64encode(bytes(resp["CiphertextBlob"])).decode("ascii")
            return dek, enc_dek_b64
        if self._master_key is None:
            raise ForensicVaultConfigError("ForensicVault master key is not initialized")
        return self._master_key, ""

    def _resolve_dek(self, encrypted_dek_b64: str) -> bytes:
        if encrypted_dek_b64:
            if not self.kms_key_id:
                raise ForensicVaultConfigError(
                    "Cannot decrypt KMS envelope entry without FORENSIC_KMS_KEY_ID"
                )
            import boto3

            kms = boto3.client("kms", region_name=self.aws_region)
            resp = kms.decrypt(
                KeyId=self.kms_key_id,
                CiphertextBlob=base64.b64decode(encrypted_dek_b64.encode("ascii")),
            )
            return bytes(resp["Plaintext"])
        if self._master_key is None:
            raise ForensicVaultConfigError("ForensicVault master key is not initialized")
        return self._master_key

    def encrypt_payload(
        self, payload: Dict[str, Any], *, associated_data: str = ""
    ) -> Dict[str, str]:
        if not self.enabled:
            raise ForensicVaultConfigError("ForensicVault is disabled")
        if not HAS_CRYPTOGRAPHY or AESGCM is None:
            raise ForensicVaultConfigError("'cryptography' package is required")
        dek, enc_dek_b64 = self._generate_dek()
        nonce = os.urandom(12)
        plaintext = json.dumps(
            payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
        aad = associated_data.encode("utf-8") if associated_data else None
        ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
        return {
            "ciphertext_b64": base64.b64encode(nonce + ciphertext).decode("ascii"),
            "key_id": self.key_id,
            "encrypted_dek_b64": enc_dek_b64,
        }

    def decrypt_payload(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        if not self.enabled:
            raise ForensicVaultConfigError("ForensicVault is disabled")
        if not HAS_CRYPTOGRAPHY or AESGCM is None:
            raise ForensicVaultConfigError("'cryptography' package is required")
        raw = base64.b64decode(str(entry["ciphertext_b64"]).encode("ascii"))
        if len(raw) < 28:  # 12-byte nonce + 16-byte GCM tag
            raise ValueError("Invalid forensic vault ciphertext length")
        nonce, ciphertext = raw[:12], raw[12:]
        dek = self._resolve_dek(str(entry.get("encrypted_dek_b64") or ""))
        ev_id = str(entry.get("event_id") or "")
        ou_id = str(entry.get("ou_id") or "")
        user_id = str(entry.get("user_id") or "")
        aad_str = _vault_aad(ev_id, ou_id, user_id) if (ev_id or ou_id or user_id) else ""
        aad = aad_str.encode("utf-8") if aad_str else None
        plaintext = AESGCM(dek).decrypt(nonce, ciphertext, aad)
        return dict(json.loads(plaintext.decode("utf-8")))

    def store_turn(
        self,
        store: Any,
        *,
        event_id: str,
        ou_id: str,
        user_id: str,
        masked_prompt: str,
        masked_output: str,
        forensic_meta: Dict[str, Any],
        retention_days: int = 90,
        legal_hold: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Persist strictly redacted/aliased turn payloads encrypted with AES-256-GCM."""
        if not self.enabled:
            return None
        clamped_days = max(90, min(730, int(retention_days)))
        now_utc = datetime.now(timezone.utc)
        retention_until = (now_utc + timedelta(days=clamped_days)).isoformat()
        payload = {
            "event_id": event_id,
            "masked_prompt": masked_prompt,
            "masked_output": masked_output,
            "forensic": forensic_meta,
        }
        aad_str = _vault_aad(event_id, str(ou_id), str(user_id))
        sealed = self.encrypt_payload(payload, associated_data=aad_str)
        entry = {
            "event_id": event_id,
            "ou_id": str(ou_id),
            "user_id": str(user_id),
            "ciphertext_b64": sealed["ciphertext_b64"],
            "key_id": sealed["key_id"],
            "encrypted_dek_b64": sealed["encrypted_dek_b64"],
            "created_at_utc": now_utc.isoformat(),
            "retention_until": retention_until,
            "legal_hold": bool(legal_hold),
        }
        store.insert_forensic_vault_entry(entry)
        return entry
