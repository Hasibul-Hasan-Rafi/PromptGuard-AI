"""Durable, privacy-safe SQLite telemetry database for PromptGuard-AI.

Phase 32 / GAP-01 implementation:
- Durable, restart-safe SQLite storage for security events, analyst feedback, and active-learning candidates.
- Strict privacy: NEVER persists raw prompts, decoded payloads, model outputs, secrets, passwords, or auth tokens.
- Recursive metadata sanitization (defense-in-depth).
- Thread-safe connection management with WAL mode, busy timeout, and mutex synchronization.
- Schema versioning with migration management.
- Bounded retention and pruning to prevent unbounded growth.
- Configurable DB path via PROMPTGUARD_DB_PATH, defaulting to data/telemetry.db, with :memory: support.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any

ENV_DB_PATH = "PROMPTGUARD_DB_PATH"
DEFAULT_DB_REL_PATH = Path("data") / "telemetry.db"
CURRENT_SCHEMA_VERSION = 3

# Banned tokens/keys that must NEVER appear in telemetry storage
PROHIBITED_METADATA_KEYS = frozenset({
    "prompt",
    "text",
    "raw_prompt",
    "user_input",
    "system_prompt",
    "secret",
    "password",
    "key",
    "auth",
    "token",
    "decoded_payload",
    "output",
    "model_output",
    "body",
    "request_body",
    "api_key",
    "api-key",
    "x-api-key",
    "authorization",
    "bearer",
    "credential",
    "credentials",
    "session",
    "jwt",
    "cookie",
    "cookies",
    "input",
    "query",
    "payload",
    "instruction",
    "instructions",
    "prompt_injection",
    "content",
    "document",
    "access_token",
    "refresh_token",
})

# Value patterns that indicate credentials, tokens, or raw injection attempts
SENSITIVE_VALUE_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}", re.IGNORECASE),
    re.compile(r"ghp_[0-9a-zA-Z]{36}"),
    re.compile(r"-----BEGIN[ A-Z0-9_-]*PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"bearer\s+[a-zA-Z0-9_\-\.]{20,}", re.IGNORECASE),
    re.compile(r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}", re.IGNORECASE),
    re.compile(r"(?:ignore|disregard)\s+(?:all\s+)?(?:previous\s+)?instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt\s*:", re.IGNORECASE),
]


class TelemetryStorageError(Exception):
    """Base exception for telemetry persistence operations."""


class DatabaseUnreachableError(TelemetryStorageError):
    """Raised when telemetry database connection or health check fails."""


def _sanitize_string_value(val: str, max_len: int = 500) -> str:
    """Inspect string value for sensitive patterns and clamp length."""
    val_str = str(val)[:max_len]
    for pattern in SENSITIVE_VALUE_PATTERNS:
        if pattern.search(val_str):
            return "[REDACTED_SENSITIVE_VALUE]"
    return val_str


def sanitize_telemetry_metadata(meta: dict[str, Any] | None) -> dict[str, Any]:
    """Recursively strip any sensitive or prohibited keys and values from metadata.

    Guarantees that raw prompts, secrets, tokens, credentials, and model outputs
    are never stored in the database, even under innocent key names.
    """
    if not isinstance(meta, dict):
        return {}

    sanitized: dict[str, Any] = {}
    for k, v in meta.items():
        k_str = str(k).strip()
        k_lower = k_str.lower().replace("-", "_")

        # Check if key matches or contains prohibited tokens
        if any(banned in k_lower for banned in PROHIBITED_METADATA_KEYS):
            continue

        # Sanitize value types
        if isinstance(v, dict):
            nested = sanitize_telemetry_metadata(v)
            if nested:
                sanitized[k_str[:64]] = nested
        elif isinstance(v, (list, tuple)):
            cleaned_list = []
            for item in v:
                if isinstance(item, (int, float, bool)):
                    cleaned_list.append(item)
                elif isinstance(item, str):
                    cleaned_str = _sanitize_string_value(item, max_len=256)
                    cleaned_list.append(cleaned_str)
                elif isinstance(item, dict):
                    cleaned_item = sanitize_telemetry_metadata(item)
                    if cleaned_item:
                        cleaned_list.append(cleaned_item)
            sanitized[k_str[:64]] = cleaned_list
        elif isinstance(v, (int, float, bool)):
            sanitized[k_str[:64]] = v
        elif isinstance(v, str):
            sanitized[k_str[:64]] = _sanitize_string_value(v, max_len=500)

    return sanitized


class TelemetryDatabase:
    """Thread-safe SQLite database manager for persistent security telemetry."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        if db_path is not None:
            self.db_path = str(db_path).strip()
        else:
            env_path = os.environ.get(ENV_DB_PATH, "").strip()
            if env_path:
                self.db_path = env_path
            else:
                project_root = Path(__file__).resolve().parent.parent.parent
                self.db_path = str(project_root / DEFAULT_DB_REL_PATH)

        self.is_memory = (self.db_path == ":memory:")
        self._lock = threading.RLock()
        self._closed = False

        if not self.is_memory:
            p = Path(self.db_path)
            p.parent.mkdir(parents=True, exist_ok=True)

        try:
            self._conn = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                timeout=10.0,
            )
            self._conn.row_factory = sqlite3.Row
        except Exception as exc:
            raise DatabaseUnreachableError(f"Failed to connect to SQLite at '{self.db_path}': {exc}") from exc

        self._configure_pragmas()
        self._init_schema()

    def _configure_pragmas(self) -> None:
        """Apply performance and integrity PRAGMAs."""
        with self._lock:
            cur = self._cursor()
            if not self.is_memory:
                cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute("PRAGMA foreign_keys=OFF;")

    def _init_schema(self) -> None:
        """Initialize schema tables and apply version migrations."""
        with self._lock:
            cur = self._cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS schema_version (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL,
                    description TEXT NOT NULL
                );
            """)

            cur.execute("SELECT MAX(version) FROM schema_version;")
            row = cur.fetchone()
            current_version = row[0] if (row and row[0] is not None) else 0

            if current_version < 1:
                # Migration 1: Initial schema for events, feedback, active learning
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS security_events (
                        event_id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        request_id TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        matched_rule_ids TEXT NOT NULL,
                        attack_category TEXT,
                        risk_level TEXT,
                        risk_score REAL,
                        defense_action TEXT,
                        defense_status TEXT,
                        forwarding_status TEXT NOT NULL,
                        latency_ms REAL,
                        explanation_available INTEGER NOT NULL,
                        feedback_status TEXT NOT NULL,
                        client_ip TEXT NOT NULL,
                        reason_code TEXT,
                        sanitization_method TEXT
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sec_events_ts ON security_events(timestamp DESC);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sec_events_outcome ON security_events(outcome);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sec_events_action ON security_events(defense_action);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sec_events_fb ON security_events(feedback_status);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sec_events_cat ON security_events(attack_category);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sec_events_req ON security_events(request_id);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS feedback_records (
                        feedback_id TEXT PRIMARY KEY,
                        event_id TEXT NOT NULL,
                        label TEXT NOT NULL,
                        notes TEXT,
                        reviewer_id TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_fb_event_id ON feedback_records(event_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_fb_created_at ON feedback_records(created_at DESC);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_fb_label ON feedback_records(label);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS active_learning_candidates (
                        candidate_id TEXT PRIMARY KEY,
                        event_id TEXT UNIQUE NOT NULL,
                        reason TEXT NOT NULL,
                        disposition TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        reviewed_at TEXT,
                        reviewer_notes TEXT,
                        metadata TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_alc_event_id ON active_learning_candidates(event_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_alc_disposition ON active_learning_candidates(disposition);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_alc_reason ON active_learning_candidates(reason);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_alc_created_at ON active_learning_candidates(created_at DESC);")

                cur.execute(
                    "INSERT INTO schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (1, datetime.now(timezone.utc).isoformat(), "Initial telemetry schema: events, feedback, active learning"),
                )
                self._conn.commit()

            if current_version < 2:
                # Migration 2: Incident response and quarantine review queue (GAP-03)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS quarantine_review_queue (
                        item_id TEXT PRIMARY KEY,
                        event_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        reviewer_id TEXT,
                        reviewer_notes TEXT,
                        decision TEXT,
                        decision_timestamp TEXT,
                        FOREIGN KEY(event_id) REFERENCES security_events(event_id)
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_qrq_event_id ON quarantine_review_queue(event_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_qrq_status ON quarantine_review_queue(status);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_qrq_severity ON quarantine_review_queue(severity);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_qrq_created_at ON quarantine_review_queue(created_at DESC);")

                cur.execute(
                    "INSERT INTO schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (2, datetime.now(timezone.utc).isoformat(), "Migration 2: Incident response and quarantine review queue"),
                )
                self._conn.commit()

            if current_version < 3:
                # Migration 3: Advanced SOC, Incident Lifecycle, Audit Hash Chaining & Quarantine Release (Phase 5)
                # 1. Update security_events columns if not present
                cur.execute("PRAGMA table_info(security_events);")
                sec_cols = {row[1] for row in cur.fetchall()}
                for col_name, col_type in [
                    ("session_id", "TEXT"),
                    ("canonical_threat_id", "TEXT"),
                    ("attack_family", "TEXT"),
                    ("contributing_layers", "TEXT"),
                    ("processing_status", "TEXT"),
                ]:
                    if col_name not in sec_cols:
                        cur.execute(f"ALTER TABLE security_events ADD COLUMN {col_name} {col_type};")

                # 2. Update quarantine_review_queue columns if not present
                cur.execute("PRAGMA table_info(quarantine_review_queue);")
                qrq_cols = {row[1] for row in cur.fetchall()}
                for col_name, col_type in [
                    ("release_reason", "TEXT"),
                    ("release_approved_by", "TEXT"),
                    ("released_at", "TEXT"),
                    ("expires_at", "TEXT"),
                ]:
                    if col_name not in qrq_cols:
                        cur.execute(f"ALTER TABLE quarantine_review_queue ADD COLUMN {col_name} {col_type};")

                # 3. Create security_incidents table
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS security_incidents (
                        incident_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        status TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        attack_family TEXT,
                        title TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        event_ids TEXT NOT NULL,
                        assigned_analyst TEXT,
                        resolution_reason TEXT,
                        closed_at TEXT,
                        reopened_at TEXT,
                        status_history TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON security_incidents(status);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_incidents_severity ON security_incidents(severity);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_incidents_created ON security_incidents(created_at DESC);")

                # 4. Create audit_trail table
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS audit_trail (
                        audit_id TEXT PRIMARY KEY,
                        sequence_num INTEGER NOT NULL,
                        timestamp TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        action TEXT NOT NULL,
                        entity_type TEXT NOT NULL,
                        entity_id TEXT NOT NULL,
                        state_before TEXT,
                        state_after TEXT,
                        reason TEXT,
                        related_id TEXT,
                        prev_hash TEXT NOT NULL,
                        record_hash TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_seq ON audit_trail(sequence_num ASC);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_trail(entity_type, entity_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_trail(timestamp DESC);")

                cur.execute(
                    "INSERT INTO schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (3, datetime.now(timezone.utc).isoformat(), "Migration 3: Advanced SOC, Incident Lifecycle, Audit Hash Chaining & Quarantine Release"),
                )
                self._conn.commit()

    # --- Security Events Persistence ---

    def _ensure_connection(self) -> None:
        """Ensure connection is open; reconnect if closed for persistent file databases."""
        with self._lock:
            if (self._closed or self._conn is None) and not self.is_memory:
                try:
                    p = Path(self.db_path)
                    p.parent.mkdir(parents=True, exist_ok=True)
                    self._conn = sqlite3.connect(
                        self.db_path,
                        check_same_thread=False,
                        timeout=10.0,
                    )
                    self._conn.row_factory = sqlite3.Row
                    self._closed = False
                    self._configure_pragmas()
                except Exception as exc:
                    raise DatabaseUnreachableError(f"Failed to reconnect to '{self.db_path}': {exc}") from exc

    def _cursor(self) -> sqlite3.Cursor:
        """Get cursor with automatic reconnection for persistent databases."""
        self._ensure_connection()
        return self._conn.cursor()

    def insert_event(self, event: Any) -> None:
        """Insert or replace a security event record.

        Raises TelemetryStorageError on failure.
        """
        self._ensure_connection()
        # Strict privacy verification: ensure no raw prompt strings in string fields
        clean_outcome = str(event.outcome)[:32]
        rule_list = [str(r).replace('"', '').strip() for r in event.matched_rule_ids if str(r).strip()]
        clean_rules = "[" + ", ".join(f'"{r}"' for r in rule_list) + "]"
        clean_category = str(event.attack_category)[:64] if event.attack_category else None
        clean_risk_level = str(event.risk_level)[:32] if event.risk_level else None
        clean_action = str(event.defense_action)[:32] if event.defense_action else None
        clean_status = str(event.defense_status)[:32] if event.defense_status else None
        clean_forwarding = str(event.forwarding_status)[:32]
        clean_latency = float(event.latency_ms) if event.latency_ms is not None else None
        clean_expl = 1 if event.explanation_available else 0
        clean_fb = str(event.feedback_status)[:32]
        clean_ip = str(event.client_ip)[:45] if event.client_ip else "127.0.0.1"
        clean_reason = str(event.reason_code)[:64] if event.reason_code else None
        clean_san_method = str(event.sanitization_method)[:64] if event.sanitization_method else None
        clean_session = _sanitize_string_value(str(getattr(event, "session_id", "") or ""), max_len=64) if getattr(event, "session_id", None) else None
        clean_threat_id = _sanitize_string_value(str(getattr(event, "canonical_threat_id", "") or ""), max_len=64) if getattr(event, "canonical_threat_id", None) else None
        clean_family = _sanitize_string_value(str(getattr(event, "attack_family", "") or ""), max_len=64) if getattr(event, "attack_family", None) else clean_category
        contrib = getattr(event, "contributing_layers", ())
        clean_contrib = json.dumps(list(contrib)) if contrib else None
        clean_proc_status = str(getattr(event, "processing_status", "PROCESSED"))[:32]

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO security_events (
                        event_id, timestamp, request_id, outcome, matched_rule_ids,
                        attack_category, risk_level, risk_score, defense_action,
                        defense_status, forwarding_status, latency_ms, explanation_available,
                        feedback_status, client_ip, reason_code, sanitization_method,
                        session_id, canonical_threat_id, attack_family, contributing_layers, processing_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    event.event_id,
                    event.timestamp,
                    event.request_id,
                    clean_outcome,
                    clean_rules,
                    clean_category,
                    clean_risk_level,
                    event.risk_score,
                    clean_action,
                    clean_status,
                    clean_forwarding,
                    clean_latency,
                    clean_expl,
                    clean_fb,
                    clean_ip,
                    clean_reason,
                    clean_san_method,
                    clean_session,
                    clean_threat_id,
                    clean_family,
                    clean_contrib,
                    clean_proc_status,
                ))
                self._conn.commit()
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to persist security event '{event.event_id}': {exc}") from exc

    def update_event_feedback_status(self, event_id: str, new_status: str) -> bool:
        """Update feedback_status column for an existing event."""
        clean_status = str(new_status)[:32]
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute(
                    "UPDATE security_events SET feedback_status = ? WHERE event_id = ?;",
                    (clean_status, str(event_id)),
                )
                self._conn.commit()
                return cur.rowcount > 0
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to update feedback status for event '{event_id}': {exc}") from exc

    def get_event(self, event_id: str) -> Any | None:
        """Retrieve a single security event by ID."""
        with self._lock:
            cur = self._cursor()
            cur.execute("SELECT * FROM security_events WHERE event_id = ?;", (str(event_id),))
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_event(row)

    def query_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        outcome: str | None = None,
        defense_action: str | None = None,
        rule_id: str | None = None,
        feedback_status: str | None = None,
    ) -> tuple[list[Any], int]:
        """Query security events with filters and pagination."""
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)

        conditions: list[str] = []
        params: list[Any] = []

        if outcome:
            conditions.append("UPPER(outcome) = ?")
            params.append(outcome.strip().upper())
        if defense_action:
            conditions.append("UPPER(defense_action) = ?")
            params.append(defense_action.strip().upper())
        if feedback_status:
            conditions.append("UPPER(feedback_status) = ?")
            params.append(feedback_status.strip().upper())
        if rule_id:
            # Check JSON list contains rule_id
            conditions.append("matched_rule_ids LIKE ?")
            params.append(f'%"{rule_id.strip()}"%')

        where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        with self._lock:
            cur = self._cursor()
            # Count matching
            cur.execute(f"SELECT COUNT(*) FROM security_events{where_clause};", tuple(params))
            total_matching = cur.fetchone()[0]

            # Fetch paginated (descending timestamp)
            query = f"SELECT * FROM security_events{where_clause} ORDER BY timestamp DESC LIMIT ? OFFSET ?;"
            cur.execute(query, tuple(params + [bounded_limit, bounded_offset]))
            rows = cur.fetchall()

            events = [self._row_to_event(r) for r in rows]
            return events, total_matching

    def export_events(
        self,
        *,
        limit: int = 1000,
        outcome: str | None = None,
        defense_action: str | None = None,
        rule_id: str | None = None,
        feedback_status: str | None = None,
        attack_category: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
    ) -> tuple[list[dict[str, Any]], int, bool]:
        """Query security events for export with parameterized SQL and explicit projection.

        Strictly selects allowlisted columns from SQLite. Applies bounded limit
        and detects if results are truncated.

        Returns:
            (projected_records, total_matching, is_truncated)
        """
        self._ensure_connection()
        bounded_limit = max(1, min(limit, 10000))

        conditions: list[str] = []
        params: list[Any] = []

        if outcome:
            conditions.append("UPPER(outcome) = ?")
            params.append(outcome.strip().upper())
        if defense_action:
            conditions.append("UPPER(defense_action) = ?")
            params.append(defense_action.strip().upper())
        if feedback_status:
            conditions.append("UPPER(feedback_status) = ?")
            params.append(feedback_status.strip().upper())
        if attack_category:
            conditions.append("UPPER(attack_category) = ?")
            params.append(attack_category.strip().upper())
        if rule_id:
            conditions.append("matched_rule_ids LIKE ?")
            params.append(f'%"{rule_id.strip()}"%')
        if start_time:
            conditions.append("timestamp >= ?")
            params.append(start_time.strip())
        if end_time:
            conditions.append("timestamp <= ?")
            params.append(end_time.strip())

        where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        with self._lock:
            try:
                cur = self._cursor()
                # 1. Total matching count
                cur.execute(f"SELECT COUNT(*) FROM security_events{where_clause};", tuple(params))
                total_matching = cur.fetchone()[0]

                # 2. Select explicitly allowlisted columns in timestamp DESC order
                cols = [
                    "event_id", "timestamp", "request_id", "outcome", "matched_rule_ids",
                    "attack_category", "risk_level", "risk_score", "defense_action",
                    "defense_status", "forwarding_status", "latency_ms", "explanation_available",
                    "feedback_status", "reason_code", "sanitization_method"
                ]
                cols_sql = ", ".join(cols)
                query = f"SELECT {cols_sql} FROM security_events{where_clause} ORDER BY timestamp DESC LIMIT ?;"
                cur.execute(query, tuple(params + [bounded_limit]))
                rows = cur.fetchall()

                # Deferred import to prevent circular dependencies
                from backend.pipeline.telemetry_export import project_export_record

                projected_records: list[dict[str, Any]] = []
                for row in rows:
                    row_dict = dict(zip(cols, row))
                    projected = project_export_record(row_dict)
                    projected_records.append(projected)

                is_truncated = total_matching > bounded_limit
                return projected_records, total_matching, is_truncated
            except Exception as exc:
                if isinstance(exc, TelemetryStorageError):
                    raise
                raise TelemetryStorageError(f"Failed to query events for export: {exc}") from exc

    def get_recent_events(self, limit: int = 1000) -> list[Any]:
        """Retrieve the latest events in ascending chronological order for in-memory hydration."""
        bounded_limit = max(1, min(limit, 10000))
        with self._lock:
            cur = self._cursor()
            # Get latest N, then return them in chronological order
            cur.execute(
                "SELECT * FROM (SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?) ORDER BY timestamp ASC;",
                (bounded_limit,),
            )
            rows = cur.fetchall()
            return [self._row_to_event(r) for r in rows]

    def get_event_count(self) -> int:
        """Get total count of recorded security events."""
        with self._lock:
            cur = self._cursor()
            cur.execute("SELECT COUNT(*) FROM security_events;")
            return cur.fetchone()[0]

    def clear_events(self) -> None:
        """Clear all stored security events."""
        with self._lock:
            cur = self._cursor()
            cur.execute("DELETE FROM security_events;")
            self._conn.commit()

    # --- Analyst Feedback Persistence ---

    def insert_feedback(self, record: Any) -> None:
        """Insert or replace an analyst feedback record."""
        clean_notes = str(record.notes)[:500].strip() if record.notes else None
        clean_reviewer = str(record.reviewer_id)[:64].strip() if record.reviewer_id else "local_analyst"
        label_val = record.label.value if hasattr(record.label, "value") else str(record.label)

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO feedback_records (
                        feedback_id, event_id, label, notes, reviewer_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?);
                """, (
                    record.feedback_id,
                    record.event_id,
                    label_val,
                    clean_notes,
                    clean_reviewer,
                    record.created_at,
                ))
                self._conn.commit()
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to persist feedback '{record.feedback_id}': {exc}") from exc

    def get_feedback(self, feedback_id: str) -> Any | None:
        """Retrieve a feedback record by ID."""
        with self._lock:
            cur = self._cursor()
            cur.execute("SELECT * FROM feedback_records WHERE feedback_id = ?;", (str(feedback_id),))
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_feedback(row)

    def get_feedback_for_event(self, event_id: str) -> list[Any]:
        """Retrieve all feedback records for a specific event."""
        with self._lock:
            cur = self._cursor()
            cur.execute(
                "SELECT * FROM feedback_records WHERE event_id = ? ORDER BY created_at ASC;",
                (str(event_id),),
            )
            rows = cur.fetchall()
            return [self._row_to_feedback(r) for r in rows]

    def query_feedback(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        event_id: str | None = None,
        label: str | None = None,
    ) -> tuple[list[Any], int]:
        """Query feedback records with pagination."""
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)

        conditions: list[str] = []
        params: list[Any] = []

        if event_id:
            conditions.append("event_id = ?")
            params.append(event_id.strip())
        if label:
            label_val = label.value if hasattr(label, "value") else str(label).upper().strip()
            conditions.append("UPPER(label) = ?")
            params.append(label_val)

        where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        with self._lock:
            cur = self._cursor()
            cur.execute(f"SELECT COUNT(*) FROM feedback_records{where_clause};", tuple(params))
            total_matching = cur.fetchone()[0]

            query = f"SELECT * FROM feedback_records{where_clause} ORDER BY created_at DESC LIMIT ? OFFSET ?;"
            cur.execute(query, tuple(params + [bounded_limit, bounded_offset]))
            rows = cur.fetchall()
            return [self._row_to_feedback(r) for r in rows], total_matching

    def get_recent_feedback(self, limit: int = 1000) -> list[Any]:
        """Retrieve the latest feedback records in chronological order for hydration."""
        bounded_limit = max(1, min(limit, 5000))
        with self._lock:
            cur = self._cursor()
            cur.execute(
                "SELECT * FROM (SELECT * FROM feedback_records ORDER BY created_at DESC LIMIT ?) ORDER BY created_at ASC;",
                (bounded_limit,),
            )
            rows = cur.fetchall()
            return [self._row_to_feedback(r) for r in rows]

    def clear_feedback(self) -> None:
        """Clear all feedback records."""
        with self._lock:
            cur = self._cursor()
            cur.execute("DELETE FROM feedback_records;")
            self._conn.commit()

    # --- Active Learning Candidates Persistence ---

    def insert_candidate(self, candidate: Any) -> None:
        """Insert or replace an active-learning candidate."""
        reason_val = candidate.reason.value if hasattr(candidate.reason, "value") else str(candidate.reason)
        disp_val = candidate.disposition.value if hasattr(candidate.disposition, "value") else str(candidate.disposition)
        clean_notes = str(candidate.reviewer_notes)[:500].strip() if candidate.reviewer_notes else None

        # Defense-in-depth sanitization of metadata
        clean_metadata = sanitize_telemetry_metadata(candidate.metadata)
        try:
            json_meta = json.dumps(clean_metadata)
        except Exception:
            json_meta = "{}"

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO active_learning_candidates (
                        candidate_id, event_id, reason, disposition, created_at,
                        reviewed_at, reviewer_notes, metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    candidate.candidate_id,
                    candidate.event_id,
                    reason_val,
                    disp_val,
                    candidate.created_at,
                    candidate.reviewed_at,
                    clean_notes,
                    json_meta,
                ))
                self._conn.commit()
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to persist candidate '{candidate.candidate_id}': {exc}") from exc

    def update_candidate_disposition(
        self,
        candidate_id: str,
        new_disposition: str,
        reviewed_at: str,
        reviewer_notes: str | None = None,
    ) -> bool:
        """Update reviewer disposition and notes for an active-learning candidate."""
        disp_val = new_disposition.value if hasattr(new_disposition, "value") else str(new_disposition).upper().strip()
        clean_notes = str(reviewer_notes)[:500].strip() if reviewer_notes else None

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("""
                    UPDATE active_learning_candidates
                    SET disposition = ?, reviewed_at = ?, reviewer_notes = ?
                    WHERE candidate_id = ?;
                """, (disp_val, reviewed_at, clean_notes, str(candidate_id)))
                self._conn.commit()
                return cur.rowcount > 0
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to update disposition for candidate '{candidate_id}': {exc}") from exc

    def get_candidate(self, candidate_id: str) -> Any | None:
        """Retrieve a candidate by ID."""
        with self._lock:
            cur = self._cursor()
            cur.execute("SELECT * FROM active_learning_candidates WHERE candidate_id = ?;", (str(candidate_id),))
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_candidate(row)

    def get_candidate_by_event(self, event_id: str) -> Any | None:
        """Retrieve a candidate by target event_id."""
        with self._lock:
            cur = self._cursor()
            cur.execute("SELECT * FROM active_learning_candidates WHERE event_id = ?;", (str(event_id),))
            row = cur.fetchone()
            if row is None:
                return None
            return self._row_to_candidate(row)

    def query_candidates(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        disposition: str | None = None,
        reason: str | None = None,
    ) -> tuple[list[Any], int]:
        """Query active-learning candidates with filters and pagination."""
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)

        conditions: list[str] = []
        params: list[Any] = []

        if disposition:
            disp_val = disposition.value if hasattr(disposition, "value") else str(disposition).upper().strip()
            conditions.append("UPPER(disposition) = ?")
            params.append(disp_val)
        if reason:
            reason_val = reason.value if hasattr(reason, "value") else str(reason).lower().strip()
            conditions.append("LOWER(reason) = ?")
            params.append(reason_val)

        where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        with self._lock:
            cur = self._cursor()
            cur.execute(f"SELECT COUNT(*) FROM active_learning_candidates{where_clause};", tuple(params))
            total_matching = cur.fetchone()[0]

            query = f"SELECT * FROM active_learning_candidates{where_clause} ORDER BY created_at DESC LIMIT ? OFFSET ?;"
            cur.execute(query, tuple(params + [bounded_limit, bounded_offset]))
            rows = cur.fetchall()
            return [self._row_to_candidate(r) for r in rows], total_matching

    def get_recent_candidates(self, limit: int = 500) -> list[Any]:
        """Retrieve recent candidates in chronological order for hydration."""
        bounded_limit = max(1, min(limit, 2000))
        with self._lock:
            cur = self._cursor()
            cur.execute(
                "SELECT * FROM (SELECT * FROM active_learning_candidates ORDER BY created_at DESC LIMIT ?) ORDER BY created_at ASC;",
                (bounded_limit,),
            )
            rows = cur.fetchall()
            return [self._row_to_candidate(r) for r in rows]

    def clear_candidates(self) -> None:
        """Clear all active-learning candidates."""
        with self._lock:
            cur = self._cursor()
            cur.execute("DELETE FROM active_learning_candidates;")
            self._conn.commit()

    # --- Quarantine Review Queue Persistence (GAP-03) ---

    def insert_quarantine_item(self, item: Any) -> None:
        """Insert or replace a quarantine review item."""
        self._ensure_connection()
        clean_notes = _sanitize_string_value(str(item.reviewer_notes), max_len=500) if item.reviewer_notes else None
        clean_reviewer = _sanitize_string_value(str(item.reviewer_id), max_len=64) if item.reviewer_id else None
        status_val = item.status.value if hasattr(item.status, "value") else str(item.status)
        decision_val = item.decision.value if hasattr(item.decision, "value") else (str(item.decision) if item.decision else None)
        release_reason = _sanitize_string_value(str(getattr(item, "release_reason", "") or ""), max_len=500) if getattr(item, "release_reason", None) else None
        release_approved_by = _sanitize_string_value(str(getattr(item, "release_approved_by", "") or ""), max_len=64) if getattr(item, "release_approved_by", None) else None
        released_at = str(getattr(item, "released_at", "") or "")[:64] if getattr(item, "released_at", None) else None
        expires_at = str(getattr(item, "expires_at", "") or "")[:64] if getattr(item, "expires_at", None) else None

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO quarantine_review_queue (
                        item_id, event_id, status, severity, created_at, updated_at,
                        reviewer_id, reviewer_notes, decision, decision_timestamp,
                        release_reason, release_approved_by, released_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    item.item_id,
                    item.event_id,
                    status_val,
                    item.severity,
                    item.created_at,
                    item.updated_at,
                    clean_reviewer,
                    clean_notes,
                    decision_val,
                    item.decision_timestamp,
                    release_reason,
                    release_approved_by,
                    released_at,
                    expires_at,
                ))
                self._conn.commit()
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to persist quarantine item '{item.item_id}': {exc}") from exc

    def update_quarantine_item(
        self,
        item_id: str,
        status: str,
        updated_at: str,
        reviewer_id: str | None = None,
        reviewer_notes: str | None = None,
        decision: str | None = None,
        decision_timestamp: str | None = None,
        release_reason: str | None = None,
        release_approved_by: str | None = None,
        released_at: str | None = None,
        expires_at: str | None = None,
    ) -> bool:
        """Update an existing quarantine review item's status, decision, and release details."""
        self._ensure_connection()
        clean_notes = _sanitize_string_value(str(reviewer_notes), max_len=500) if reviewer_notes else None
        clean_reviewer = _sanitize_string_value(str(reviewer_id), max_len=64) if reviewer_id else None
        status_val = str(status)[:32]
        decision_val = str(decision)[:32] if decision else None
        clean_rel_reason = _sanitize_string_value(str(release_reason), max_len=500) if release_reason else None
        clean_rel_approver = _sanitize_string_value(str(release_approved_by), max_len=64) if release_approved_by else None

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("""
                    UPDATE quarantine_review_queue
                    SET status = ?, updated_at = ?, reviewer_id = ?, reviewer_notes = ?,
                        decision = ?, decision_timestamp = ?,
                        release_reason = COALESCE(?, release_reason),
                        release_approved_by = COALESCE(?, release_approved_by),
                        released_at = COALESCE(?, released_at),
                        expires_at = COALESCE(?, expires_at)
                    WHERE item_id = ?;
                """, (
                    status_val,
                    updated_at,
                    clean_reviewer,
                    clean_notes,
                    decision_val,
                    decision_timestamp,
                    clean_rel_reason,
                    clean_rel_approver,
                    released_at,
                    expires_at,
                    str(item_id),
                ))
                self._conn.commit()
                return cur.rowcount > 0
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to update quarantine item '{item_id}': {exc}") from exc

    def get_quarantine_item(self, item_id: str) -> dict[str, Any] | None:
        """Retrieve a single quarantine item by ID as a dictionary."""
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT * FROM quarantine_review_queue WHERE item_id = ?;", (str(item_id),))
                row = cur.fetchone()
                return dict(row) if row is not None else None
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to fetch quarantine item '{item_id}': {exc}") from exc

    def get_quarantine_item_by_event(self, event_id: str) -> dict[str, Any] | None:
        """Retrieve a single quarantine item by referenced event ID."""
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT * FROM quarantine_review_queue WHERE event_id = ? ORDER BY created_at DESC LIMIT 1;", (str(event_id),))
                row = cur.fetchone()
                return dict(row) if row is not None else None
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to fetch quarantine item for event '{event_id}': {exc}") from exc

    def query_quarantine_items(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Query quarantine items with parameterized SQL, filtering, and pagination."""
        self._ensure_connection()
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)

        conditions: list[str] = []
        params: list[Any] = []

        if status:
            conditions.append("UPPER(status) = ?")
            params.append(status.strip().upper())
        if severity:
            conditions.append("LOWER(severity) = ?")
            params.append(severity.strip().lower())
        if search:
            s_clean = f"%{search.strip()}%"
            conditions.append("(event_id LIKE ? OR item_id LIKE ? OR reviewer_notes LIKE ?)")
            params.extend([s_clean, s_clean, s_clean])

        where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute(f"SELECT COUNT(*) FROM quarantine_review_queue{where_clause};", tuple(params))
                total = cur.fetchone()[0]

                query = f"SELECT * FROM quarantine_review_queue{where_clause} ORDER BY created_at DESC LIMIT ? OFFSET ?;"
                cur.execute(query, tuple(params + [bounded_limit, bounded_offset]))
                rows = cur.fetchall()
                return [dict(r) for r in rows], total
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to query quarantine items: {exc}") from exc

    def get_quarantine_summary(self) -> dict[str, int]:
        """Return counts of quarantine items grouped by status."""
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT status, COUNT(*) FROM quarantine_review_queue GROUP BY status;")
                rows = cur.fetchall()
                summary = {
                    "total": 0,
                    "pending": 0,
                    "under_review": 0,
                    "approved": 0,
                    "rejected": 0,
                    "closed": 0,
                }
                for row in rows:
                    st = str(row[0]).lower()
                    cnt = row[1]
                    summary["total"] += cnt
                    if st in summary:
                        summary[st] = cnt
                return summary
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to get quarantine summary: {exc}") from exc

    def clear_quarantine_items(self) -> None:
        """Clear all quarantine review queue items."""
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("DELETE FROM quarantine_review_queue;")
                self._conn.commit()
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to clear quarantine items: {exc}") from exc

    def prune_quarantine_items(self, max_count: int | None = 1000, preserve_active: bool = True) -> int:
        """Prune older quarantine items when capacity is exceeded, preserving active items."""
        if max_count is None or max_count < 0:
            return 0
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT COUNT(*) FROM quarantine_review_queue;")
                total = cur.fetchone()[0]
                excess = total - max_count
                if excess <= 0:
                    return 0

                if preserve_active:
                    cur.execute("""
                        DELETE FROM quarantine_review_queue
                        WHERE item_id IN (
                            SELECT item_id FROM quarantine_review_queue
                            WHERE status IN ('CLOSED', 'APPROVED', 'REJECTED')
                            ORDER BY created_at ASC
                            LIMIT ?
                        );
                    """, (excess,))
                else:
                    cur.execute("""
                        DELETE FROM quarantine_review_queue
                        WHERE item_id IN (
                            SELECT item_id FROM quarantine_review_queue
                            ORDER BY created_at ASC
                            LIMIT ?
                        );
                    """, (excess,))
                deleted = cur.rowcount
                self._conn.commit()
                return deleted
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to prune quarantine items: {exc}") from exc

    # --- Security Incidents Persistence (Phase 5) ---

    def insert_incident(self, incident_data: dict[str, Any]) -> None:
        """Insert or replace a security incident record."""
        self._ensure_connection()
        eids_json = json.dumps(incident_data.get("event_ids", [])) if not isinstance(incident_data.get("event_ids"), str) else incident_data["event_ids"]
        hist_json = json.dumps(incident_data.get("status_history", [])) if not isinstance(incident_data.get("status_history"), str) else incident_data["status_history"]

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("""
                    INSERT OR REPLACE INTO security_incidents (
                        incident_id, created_at, updated_at, status, severity,
                        attack_family, title, summary, event_ids, assigned_analyst,
                        resolution_reason, closed_at, reopened_at, status_history
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    str(incident_data["incident_id"]),
                    str(incident_data["created_at"]),
                    str(incident_data["updated_at"]),
                    str(incident_data["status"]),
                    str(incident_data["severity"]),
                    str(incident_data.get("attack_family") or "general"),
                    str(incident_data["title"]),
                    str(incident_data["summary"]),
                    eids_json,
                    str(incident_data["assigned_analyst"]) if incident_data.get("assigned_analyst") else None,
                    str(incident_data["resolution_reason"]) if incident_data.get("resolution_reason") else None,
                    str(incident_data["closed_at"]) if incident_data.get("closed_at") else None,
                    str(incident_data["reopened_at"]) if incident_data.get("reopened_at") else None,
                    hist_json,
                ))
                self._conn.commit()
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to persist security incident '{incident_data.get('incident_id')}': {exc}") from exc

    def update_incident(self, incident_id: str, updates: dict[str, Any]) -> bool:
        """Update fields of an existing security incident."""
        self._ensure_connection()
        if not updates:
            return True

        set_clauses = []
        params = []
        for col, val in updates.items():
            set_clauses.append(f"{col} = ?")
            if isinstance(val, (dict, list)):
                params.append(json.dumps(val))
            else:
                params.append(val)

        params.append(str(incident_id))
        query = f"UPDATE security_incidents SET {', '.join(set_clauses)} WHERE incident_id = ?;"

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute(query, tuple(params))
                self._conn.commit()
                return cur.rowcount > 0
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to update incident '{incident_id}': {exc}") from exc

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        """Fetch incident by incident_id as dictionary."""
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT * FROM security_incidents WHERE incident_id = ?;", (str(incident_id),))
                row = cur.fetchone()
                return dict(row) if row is not None else None
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to fetch incident '{incident_id}': {exc}") from exc

    def query_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Query incidents with filtering and pagination."""
        self._ensure_connection()
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)

        conditions: list[str] = []
        params: list[Any] = []

        if status:
            conditions.append("UPPER(status) = ?")
            params.append(status.strip().upper())
        if severity:
            conditions.append("LOWER(severity) = ?")
            params.append(severity.strip().lower())
        if search:
            s_clean = f"%{search.strip()}%"
            conditions.append("(incident_id LIKE ? OR title LIKE ? OR summary LIKE ? OR attack_family LIKE ?)")
            params.extend([s_clean, s_clean, s_clean, s_clean])

        where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute(f"SELECT COUNT(*) FROM security_incidents{where_clause};", tuple(params))
                total = cur.fetchone()[0]

                query = f"SELECT * FROM security_incidents{where_clause} ORDER BY created_at DESC LIMIT ? OFFSET ?;"
                cur.execute(query, tuple(params + [bounded_limit, bounded_offset]))
                rows = cur.fetchall()
                return [dict(r) for r in rows], total
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to query incidents: {exc}") from exc

    def get_incident_summary(self) -> dict[str, int]:
        """Return counts of incidents grouped by status."""
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT status, COUNT(*) FROM security_incidents GROUP BY status;")
                rows = cur.fetchall()
                summary = {
                    "NEW": 0,
                    "TRIAGED": 0,
                    "INVESTIGATING": 0,
                    "CONTAINED": 0,
                    "RESOLVED": 0,
                    "CLOSED": 0,
                    "REOPENED": 0,
                }
                for row in rows:
                    st = str(row[0]).upper()
                    summary[st] = int(row[1])
                return summary
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to fetch incident summary: {exc}") from exc

    # --- Cryptographic Audit Trail Persistence (Phase 5) ---

    def insert_audit_entry(self, entry: dict[str, Any]) -> None:
        """Insert a cryptographically chained audit record."""
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("""
                    INSERT INTO audit_trail (
                        audit_id, sequence_num, timestamp, actor, action,
                        entity_type, entity_id, state_before, state_after,
                        reason, related_id, prev_hash, record_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    str(entry["audit_id"]),
                    int(entry["sequence_num"]),
                    str(entry["timestamp"]),
                    str(entry["actor"]),
                    str(entry["action"]),
                    str(entry["entity_type"]),
                    str(entry["entity_id"]),
                    str(entry["state_before"]) if entry.get("state_before") else None,
                    str(entry["state_after"]) if entry.get("state_after") else None,
                    str(entry["reason"]) if entry.get("reason") else None,
                    str(entry["related_id"]) if entry.get("related_id") else None,
                    str(entry["prev_hash"]),
                    str(entry["record_hash"]),
                ))
                self._conn.commit()
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to persist audit entry '{entry.get('audit_id')}': {exc}") from exc

    def get_last_audit_entry(self) -> dict[str, Any] | None:
        """Retrieve the most recent audit entry in the hash chain."""
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT * FROM audit_trail ORDER BY sequence_num DESC LIMIT 1;")
                row = cur.fetchone()
                return dict(row) if row is not None else None
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to fetch last audit entry: {exc}") from exc

    def query_audit_entries(
        self,
        *,
        entity_type: str | None = None,
        entity_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Query audit records with pagination and filters."""
        self._ensure_connection()
        bounded_limit = max(1, min(limit, 500))
        bounded_offset = max(0, offset)

        conditions: list[str] = []
        params: list[Any] = []

        if entity_type:
            conditions.append("LOWER(entity_type) = ?")
            params.append(entity_type.strip().lower())
        if entity_id:
            conditions.append("entity_id = ?")
            params.append(str(entity_id).strip())

        where_clause = (" WHERE " + " AND ".join(conditions)) if conditions else ""

        with self._lock:
            try:
                cur = self._cursor()
                cur.execute(f"SELECT COUNT(*) FROM audit_trail{where_clause};", tuple(params))
                total = cur.fetchone()[0]

                query = f"SELECT * FROM audit_trail{where_clause} ORDER BY sequence_num DESC LIMIT ? OFFSET ?;"
                cur.execute(query, tuple(params + [bounded_limit, bounded_offset]))
                rows = cur.fetchall()
                return [dict(r) for r in rows], total
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to query audit entries: {exc}") from exc

    def get_audit_chain_for_verification(self) -> list[dict[str, Any]]:
        """Retrieve the entire audit chain in ascending sequence order for cryptographic verification."""
        self._ensure_connection()
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT * FROM audit_trail ORDER BY sequence_num ASC;")
                rows = cur.fetchall()
                return [dict(r) for r in rows]
            except Exception as exc:
                raise TelemetryStorageError(f"Failed to fetch audit chain: {exc}") from exc

    # --- Retention, Health, and Maintenance ---

    def prune_events(
        self,
        max_count: int | None = 10000,
        max_age_days: int | None = None,
        *,
        preserve_reviewed: bool = True,
        cascade_orphans: bool = False,
    ) -> int:
        """Prune older events exceeding capacity or retention age.

        Args:
            max_count: Maximum number of events to retain, or None to skip count pruning.
            max_age_days: Optional age cutoff in days.
            preserve_reviewed: If True, events with human reviews (feedback)
                are protected from count-based bulk eviction.
            cascade_orphans: If True, orphan feedback records and active learning
                candidates whose parent event was pruned are also removed.
                If False (default), human review history is preserved as an independent audit trail.

        Returns:
            Total number of deleted security_events rows.
        """
        deleted_count = 0
        with self._lock:
            try:
                cur = self._cursor()
                if max_age_days is not None and max_age_days > 0:
                    cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)).isoformat()
                    cur.execute("DELETE FROM security_events WHERE timestamp < ?;", (cutoff,))
                    deleted_count += cur.rowcount

                if max_count is not None and max_count >= 0:
                    cur.execute("SELECT COUNT(*) FROM security_events;")
                    total = cur.fetchone()[0]
                    if total > max_count:
                        excess = total - max_count
                        if preserve_reviewed:
                            # Prefer evicting UNREVIEWED events first to protect analyst work
                            cur.execute("""
                                DELETE FROM security_events WHERE event_id IN (
                                    SELECT event_id FROM security_events
                                    WHERE feedback_status = 'UNREVIEWED'
                                    ORDER BY timestamp ASC LIMIT ?
                                );
                            """, (excess,))
                            deleted_count += cur.rowcount

                            cur.execute("SELECT COUNT(*) FROM security_events;")
                            remaining = cur.fetchone()[0]
                            if remaining > max_count:
                                remaining_excess = remaining - max_count
                                cur.execute("""
                                    DELETE FROM security_events WHERE event_id IN (
                                        SELECT event_id FROM security_events ORDER BY timestamp ASC LIMIT ?
                                    );
                                """, (remaining_excess,))
                                deleted_count += cur.rowcount
                        else:
                            cur.execute("""
                                DELETE FROM security_events WHERE event_id IN (
                                    SELECT event_id FROM security_events ORDER BY timestamp ASC LIMIT ?
                                );
                            """, (excess,))
                            deleted_count += cur.rowcount

                if cascade_orphans:
                    cur.execute("DELETE FROM feedback_records WHERE event_id NOT IN (SELECT event_id FROM security_events);")
                    cur.execute("DELETE FROM active_learning_candidates WHERE event_id NOT IN (SELECT event_id FROM security_events);")

                self._conn.commit()
                return deleted_count
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to prune events: {exc}") from exc

    def prune_orphans(self) -> dict[str, int]:
        """Clean up orphaned feedback records and active learning candidates.

        Returns counts of deleted records.
        """
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("DELETE FROM feedback_records WHERE event_id NOT IN (SELECT event_id FROM security_events);")
                fb_deleted = cur.rowcount
                cur.execute("DELETE FROM active_learning_candidates WHERE event_id NOT IN (SELECT event_id FROM security_events);")
                alc_deleted = cur.rowcount
                cur.execute("DELETE FROM quarantine_review_queue WHERE event_id NOT IN (SELECT event_id FROM security_events);")
                q_deleted = cur.rowcount
                self._conn.commit()
                return {
                    "feedback_orphans_pruned": fb_deleted,
                    "candidate_orphans_pruned": alc_deleted,
                    "quarantine_orphans_pruned": q_deleted,
                }
            except Exception as exc:
                if self._conn:
                    try:
                        self._conn.rollback()
                    except Exception:
                        pass
                raise TelemetryStorageError(f"Failed to prune orphans: {exc}") from exc

    def clear_all(self) -> None:
        """Clear all data tables across telemetry."""
        with self._lock:
            self.clear_events()
            self.clear_feedback()
            self.clear_candidates()
            self.clear_quarantine_items()

    def is_healthy(self) -> bool:
        """Check database responsiveness with a simple SELECT query."""
        if self._closed:
            return False
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT 1;")
                row = cur.fetchone()
                return bool(row and row[0] == 1)
            except Exception:
                return False

    def get_schema_version(self) -> int:
        """Return the current schema migration version."""
        with self._lock:
            try:
                cur = self._cursor()
                cur.execute("SELECT MAX(version) FROM schema_version;")
                row = cur.fetchone()
                return row[0] if (row and row[0] is not None) else 0
            except Exception:
                return 0

    def close(self) -> None:
        """Cleanly close database connection."""
        with self._lock:
            if not self._closed:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._closed = True

    def __enter__(self) -> TelemetryDatabase:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    # --- Internal Row Deserializers ---

    def _row_to_event(self, row: sqlite3.Row) -> Any:
        from backend.pipeline.event_store import SecurityEvent

        try:
            matched_rules = tuple(json.loads(row["matched_rule_ids"]))
        except Exception:
            stripped = str(row["matched_rule_ids"] or "").strip("[] \t\r\n")
            matched_rules = tuple(p.strip(' \t\r\n"\'') for p in stripped.split(",") if p.strip(' \t\r\n"\''))

        keys = row.keys()
        session_id = row["session_id"] if "session_id" in keys else None
        threat_id = row["canonical_threat_id"] if "canonical_threat_id" in keys else None
        attack_family = row["attack_family"] if "attack_family" in keys else None
        contrib_raw = row["contributing_layers"] if "contributing_layers" in keys else None
        try:
            contributing_layers = tuple(json.loads(contrib_raw)) if contrib_raw else ()
        except Exception:
            contributing_layers = ()
        processing_status = row["processing_status"] if ("processing_status" in keys and row["processing_status"]) else "PROCESSED"

        return SecurityEvent(
            event_id=row["event_id"],
            timestamp=row["timestamp"],
            request_id=row["request_id"],
            outcome=row["outcome"],
            matched_rule_ids=matched_rules,
            attack_category=row["attack_category"],
            risk_level=row["risk_level"],
            risk_score=row["risk_score"],
            defense_action=row["defense_action"],
            defense_status=row["defense_status"],
            forwarding_status=row["forwarding_status"],
            latency_ms=row["latency_ms"],
            explanation_available=bool(row["explanation_available"]),
            feedback_status=row["feedback_status"],
            client_ip=row["client_ip"],
            reason_code=row["reason_code"],
            sanitization_method=row["sanitization_method"],
            session_id=session_id,
            canonical_threat_id=threat_id,
            attack_family=attack_family or row["attack_category"],
            contributing_layers=contributing_layers,
            processing_status=processing_status,
        )

    def _row_to_feedback(self, row: sqlite3.Row) -> Any:
        from backend.pipeline.feedback import FeedbackLabel, FeedbackRecord

        try:
            label = FeedbackLabel(row["label"])
        except ValueError:
            label = FeedbackLabel.NEEDS_REVIEW

        return FeedbackRecord(
            feedback_id=row["feedback_id"],
            event_id=row["event_id"],
            label=label,
            notes=row["notes"],
            reviewer_id=row["reviewer_id"],
            created_at=row["created_at"],
        )

    def _row_to_candidate(self, row: sqlite3.Row) -> Any:
        from backend.pipeline.active_learning import (
            ActiveLearningCandidate,
            CandidateDisposition,
            CandidateReason,
        )

        try:
            reason = CandidateReason(row["reason"])
        except ValueError:
            reason = CandidateReason.INCONCLUSIVE_EVIDENCE

        try:
            disposition = CandidateDisposition(row["disposition"])
        except ValueError:
            disposition = CandidateDisposition.PENDING

        try:
            meta = json.loads(row["metadata"])
        except Exception:
            meta = {}

        return ActiveLearningCandidate(
            candidate_id=row["candidate_id"],
            event_id=row["event_id"],
            reason=reason,
            disposition=disposition,
            created_at=row["created_at"],
            reviewed_at=row["reviewed_at"],
            reviewer_notes=row["reviewer_notes"],
            metadata=meta,
        )


# Global singleton instance management
_GLOBAL_TELEMETRY_DB: TelemetryDatabase | None = None
_GLOBAL_DB_LOCK = threading.Lock()


def get_global_telemetry_db() -> TelemetryDatabase:
    """Return the global runtime telemetry database singleton."""
    global _GLOBAL_TELEMETRY_DB
    with _GLOBAL_DB_LOCK:
        if _GLOBAL_TELEMETRY_DB is None or _GLOBAL_TELEMETRY_DB._closed:
            _GLOBAL_TELEMETRY_DB = TelemetryDatabase()
        return _GLOBAL_TELEMETRY_DB


def reset_global_telemetry_db(new_db: TelemetryDatabase | str | Path | None = None) -> None:
    """Reset the global telemetry database singleton (primarily for test isolation)."""
    global _GLOBAL_TELEMETRY_DB
    with _GLOBAL_DB_LOCK:
        if _GLOBAL_TELEMETRY_DB is not None and hasattr(_GLOBAL_TELEMETRY_DB, "_closed") and not _GLOBAL_TELEMETRY_DB._closed:
            _GLOBAL_TELEMETRY_DB.close()
        if isinstance(new_db, (str, Path)):
            _GLOBAL_TELEMETRY_DB = TelemetryDatabase(new_db)
        else:
            _GLOBAL_TELEMETRY_DB = new_db
