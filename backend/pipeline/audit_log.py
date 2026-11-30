"""Cryptographic Append-Only Audit Trail with SHA-256 Hash Chaining.

Phase 5 SOC & Incident Response Implementation:
- Records all security-relevant operational actions: incident lifecycle transitions,
  quarantine actions, release approvals, analyst review decisions, and export operations.
- Cryptographically links each record to its predecessor via SHA-256 hash chaining.
- Provides a verification routine `verify_chain_integrity()` to detect tampering, deletion,
  or broken sequence links.
- Strips sensitive tokens, passwords, and raw prompt content prior to hashing and storage.

SECURITY & AUDIT NOTICE:
This module provides application-level append-only hash chaining. It detects unauthorized
application-level alterations and sequence gaps. It does NOT claim hardware WORM storage,
TPM/HSM backing, or protection against direct privileged filesystem SQLite alterations.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import threading
from typing import Any
import uuid

from backend.pipeline.telemetry_db import (
    TelemetryDatabase,
    TelemetryStorageError,
    _sanitize_string_value,
    get_global_telemetry_db,
)

GENESIS_PREV_HASH = "0" * 64


def compute_audit_hash(
    sequence_num: int,
    timestamp: str,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str,
    state_before: str | None,
    state_after: str | None,
    reason: str | None,
    related_id: str | None,
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 digest over canonical audit entry attributes."""
    canonical_str = (
        f"{sequence_num}|"
        f"{timestamp}|"
        f"{actor}|"
        f"{action}|"
        f"{entity_type}|"
        f"{entity_id}|"
        f"{state_before or ''}|"
        f"{state_after or ''}|"
        f"{reason or ''}|"
        f"{related_id or ''}|"
        f"{prev_hash}"
    )
    return hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    """Immutable audit trail entry."""

    audit_id: str
    sequence_num: int
    timestamp: str
    actor: str
    action: str
    entity_type: str
    entity_id: str
    state_before: str | None
    state_after: str | None
    reason: str | None
    related_id: str | None
    prev_hash: str
    record_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditLogger:
    """Thread-safe, append-only cryptographic audit logger."""

    def __init__(
        self,
        db: TelemetryDatabase | None = None,
        *,
        use_global_db: bool = False,
    ) -> None:
        self._use_global_db = use_global_db or (db is None)
        self._custom_db = db if not self._use_global_db else None
        self._lock = threading.RLock()

    @property
    def _db(self) -> TelemetryDatabase:
        if self._use_global_db or self._custom_db is None:
            return get_global_telemetry_db()
        return self._custom_db

    def record_action(
        self,
        *,
        actor: str,
        action: str,
        entity_type: str,
        entity_id: str,
        state_before: str | None = None,
        state_after: str | None = None,
        reason: str | None = None,
        related_id: str | None = None,
    ) -> AuditEntry:
        """Atomically record a security-relevant event with cryptographic hash chaining."""
        with self._lock:
            db = self._db
            last_entry = db.get_last_audit_entry()

            if last_entry is None:
                sequence_num = 1
                prev_hash = GENESIS_PREV_HASH
            else:
                sequence_num = int(last_entry["sequence_num"]) + 1
                prev_hash = str(last_entry["record_hash"])

            audit_id = f"aud_{uuid.uuid4().hex[:16]}"
            timestamp = datetime.now(timezone.utc).isoformat()

            # Sanitize values to prevent credential/prompt leakage
            clean_actor = _sanitize_string_value(str(actor), max_len=64).strip() or "system"
            clean_action = str(action).upper().strip()[:64]
            clean_entity_type = str(entity_type).lower().strip()[:32]
            clean_entity_id = str(entity_id).strip()[:64]
            clean_before = _sanitize_string_value(str(state_before), max_len=500) if state_before else None
            clean_after = _sanitize_string_value(str(state_after), max_len=500) if state_after else None
            clean_reason = _sanitize_string_value(str(reason), max_len=500) if reason else None
            clean_related = str(related_id).strip()[:64] if related_id else None

            record_hash = compute_audit_hash(
                sequence_num=sequence_num,
                timestamp=timestamp,
                actor=clean_actor,
                action=clean_action,
                entity_type=clean_entity_type,
                entity_id=clean_entity_id,
                state_before=clean_before,
                state_after=clean_after,
                reason=clean_reason,
                related_id=clean_related,
                prev_hash=prev_hash,
            )

            entry_dict = {
                "audit_id": audit_id,
                "sequence_num": sequence_num,
                "timestamp": timestamp,
                "actor": clean_actor,
                "action": clean_action,
                "entity_type": clean_entity_type,
                "entity_id": clean_entity_id,
                "state_before": clean_before,
                "state_after": clean_after,
                "reason": clean_reason,
                "related_id": clean_related,
                "prev_hash": prev_hash,
                "record_hash": record_hash,
            }

            db.insert_audit_entry(entry_dict)

            return AuditEntry(**entry_dict)

    def verify_chain_integrity(self) -> tuple[bool, int | None, str]:
        """Verify cryptographic integrity of the audit chain from genesis.

        Returns:
            (is_valid, broken_sequence_num, details_str)
        """
        with self._lock:
            db = self._db
            chain = db.get_audit_chain_for_verification()

            if not chain:
                return True, None, "Audit chain is empty; 0 records."

            expected_prev_hash = GENESIS_PREV_HASH

            for expected_seq, entry in enumerate(chain, start=1):
                seq = int(entry["sequence_num"])
                if seq != expected_seq:
                    return (
                        False,
                        seq,
                        f"Sequence gap detected: expected {expected_seq}, found {seq}.",
                    )

                prev_h = str(entry["prev_hash"])
                if prev_h != expected_prev_hash:
                    return (
                        False,
                        seq,
                        f"Broken chain link at sequence {seq}: prev_hash does not match predecessor.",
                    )

                computed = compute_audit_hash(
                    sequence_num=seq,
                    timestamp=entry["timestamp"],
                    actor=entry["actor"],
                    action=entry["action"],
                    entity_type=entry["entity_type"],
                    entity_id=entry["entity_id"],
                    state_before=entry["state_before"],
                    state_after=entry["state_after"],
                    reason=entry["reason"],
                    related_id=entry["related_id"],
                    prev_hash=prev_h,
                )

                if computed != str(entry["record_hash"]):
                    return (
                        False,
                        seq,
                        f"Tampered record digest at sequence {seq}: computed {computed[:12]}... != stored {entry['record_hash'][:12]}...",
                    )

                expected_prev_hash = str(entry["record_hash"])

            return True, None, f"Audit chain verified successfully: {len(chain)} records intact."

    def query_audit_trail(
        self,
        *,
        entity_type: str | None = None,
        entity_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Retrieve audit records with filtering and pagination."""
        with self._lock:
            return self._db.query_audit_entries(
                entity_type=entity_type,
                entity_id=entity_id,
                limit=limit,
                offset=offset,
            )


# Global singleton
_GLOBAL_AUDIT_LOGGER: AuditLogger | None = None
_GLOBAL_AUDIT_LOCK = threading.Lock()


def get_global_audit_logger() -> AuditLogger:
    """Get the runtime global AuditLogger singleton."""
    global _GLOBAL_AUDIT_LOGGER
    with _GLOBAL_AUDIT_LOCK:
        if _GLOBAL_AUDIT_LOGGER is None:
            _GLOBAL_AUDIT_LOGGER = AuditLogger(use_global_db=True)
        return _GLOBAL_AUDIT_LOGGER


def reset_global_audit_logger(logger: AuditLogger | None = None) -> None:
    """Reset the global AuditLogger singleton for tests."""
    global _GLOBAL_AUDIT_LOGGER
    with _GLOBAL_AUDIT_LOCK:
        _GLOBAL_AUDIT_LOGGER = logger

