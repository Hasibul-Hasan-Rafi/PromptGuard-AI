"""Durable SQLite database manager for the PromptGuard-AI user & auth platform.

Phase 2 implementation:
- Completely isolated in data/platform.db (never touches data/telemetry.db).
- Uses PRAGMA journal_mode=WAL, PRAGMA synchronous=NORMAL, PRAGMA busy_timeout=5000.
- Enables PRAGMA foreign_keys=ON for strict relational integrity.
- Manages additive schema migrations for users, oauth_accounts, sessions, tokens, 2fa, and audit.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any

ENV_PLATFORM_DB_PATH = "PROMPTGUARD_PLATFORM_DB_PATH"
DEFAULT_PLATFORM_DB_PATH = Path("data") / "platform.db"


class PlatformDatabase:
    """Thread-safe SQLite manager for the authentication and platform database."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        if db_path is not None:
            self.db_path = str(db_path).strip()
        else:
            env_path = os.environ.get(ENV_PLATFORM_DB_PATH, "").strip()
            if env_path:
                self.db_path = env_path
            else:
                project_root = Path(__file__).resolve().parent.parent.parent
                self.db_path = str(project_root / DEFAULT_PLATFORM_DB_PATH)

        self.is_memory = (self.db_path == ":memory:")
        self._lock = threading.RLock()

        if not self.is_memory:
            p = Path(self.db_path)
            p.parent.mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row

        self._configure_pragmas()
        self._init_schema()

    def _cursor(self) -> sqlite3.Cursor:
        return self._conn.cursor()

    def _configure_pragmas(self) -> None:
        """Apply performance and relational integrity PRAGMAs."""
        with self._lock:
            cur = self._cursor()
            if not self.is_memory:
                cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute("PRAGMA foreign_keys=ON;")

    def _init_schema(self) -> None:
        """Initialize additive schema and run versioned migrations."""
        with self._lock:
            cur = self._cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS platform_schema_version (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL,
                    description TEXT NOT NULL
                );
            """)

            cur.execute("SELECT MAX(version) FROM platform_schema_version;")
            row = cur.fetchone()
            current_version = row[0] if (row and row[0] is not None) else 0

            if current_version < 1:
                # Migration 1: Users, OAuth Accounts, Sessions, Tokens, 2FA, and Audit Log
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        id TEXT PRIMARY KEY,
                        email TEXT UNIQUE NOT NULL COLLATE NOCASE,
                        username TEXT UNIQUE COLLATE NOCASE,
                        avatar_data TEXT,
                        role_title TEXT DEFAULT 'Security Analyst',
                        bio TEXT DEFAULT '',
                        theme_preference TEXT DEFAULT 'dark',
                        password_hash TEXT,
                        full_name TEXT,
                        is_verified INTEGER NOT NULL DEFAULT 0,
                        role TEXT NOT NULL DEFAULT 'user',
                        failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                        locked_until TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);")
                cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username) WHERE username IS NOT NULL;")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS oauth_accounts (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        provider TEXT NOT NULL,
                        provider_user_id TEXT NOT NULL,
                        email TEXT NOT NULL COLLATE NOCASE,
                        created_at TEXT NOT NULL,
                        UNIQUE(provider, provider_user_id)
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_oauth_user_id ON oauth_accounts(user_id);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS sessions (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        refresh_token_hash TEXT NOT NULL UNIQUE,
                        ip_address TEXT NOT NULL,
                        user_agent TEXT NOT NULL,
                        device_label TEXT,
                        is_remember_me INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        last_used_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        revoked_at TEXT
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(refresh_token_hash);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS rotated_refresh_tokens (
                        token_hash TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        rotated_at TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_rotated_tokens_hash ON rotated_refresh_tokens(token_hash);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS verification_tokens (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        token_hash TEXT NOT NULL UNIQUE,
                        token_type TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        used_at TEXT,
                        created_at TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_verif_tokens_hash ON verification_tokens(token_hash);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_verif_tokens_user ON verification_tokens(user_id);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS two_factor_auth (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
                        totp_secret TEXT NOT NULL,
                        recovery_codes_hash TEXT NOT NULL,
                        is_enabled INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_2fa_user_id ON two_factor_auth(user_id);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS auth_audit_log (
                        id TEXT PRIMARY KEY,
                        user_id TEXT,
                        event TEXT NOT NULL,
                        ip_address TEXT NOT NULL,
                        user_agent TEXT NOT NULL,
                        details TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_user ON auth_audit_log(user_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_event ON auth_audit_log(event);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON auth_audit_log(timestamp DESC);")

                cur.execute(
                    "INSERT INTO platform_schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (1, datetime.now(timezone.utc).isoformat(), "Initial auth schema: users, oauth, sessions, tokens, 2fa, audit"),
                )
                self._conn.commit()

            if current_version < 2:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS rotated_refresh_tokens (
                        token_hash TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        rotated_at TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_rotated_tokens_hash ON rotated_refresh_tokens(token_hash);")
                cur.execute(
                    "INSERT INTO platform_schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (2, datetime.now(timezone.utc).isoformat(), "Add rotated_refresh_tokens for reuse detection"),
                )
                self._conn.commit()

            if current_version < 3:
                # Migration 3: API Keys, Usage Tracking, Webhooks, Delivery Queue, Block Events
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS api_keys (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        name TEXT NOT NULL,
                        key_prefix TEXT NOT NULL,
                        key_hash TEXT UNIQUE NOT NULL,
                        key_type TEXT NOT NULL DEFAULT 'live',
                        tier TEXT NOT NULL DEFAULT 'free',
                        scopes TEXT NOT NULL DEFAULT '["scan"]',
                        request_count INTEGER NOT NULL DEFAULT 0,
                        last_used_at TEXT,
                        expires_at TEXT,
                        is_active INTEGER NOT NULL DEFAULT 1,
                        is_auto_blocked INTEGER NOT NULL DEFAULT 0,
                        auto_blocked_at TEXT,
                        auto_blocked_reason TEXT,
                        created_at TEXT NOT NULL,
                        revoked_at TEXT
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(key_prefix);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS api_key_usage (
                        id TEXT PRIMARY KEY,
                        api_key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
                        timestamp TEXT NOT NULL,
                        endpoint TEXT NOT NULL,
                        status_code INTEGER NOT NULL,
                        action_taken TEXT NOT NULL,
                        risk_score REAL NOT NULL,
                        threat_category TEXT,
                        latency_ms REAL NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_api_usage_key ON api_key_usage(api_key_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_api_usage_ts ON api_key_usage(timestamp);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS webhooks (
                        id TEXT PRIMARY KEY,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        url TEXT NOT NULL,
                        description TEXT,
                        events TEXT NOT NULL DEFAULT '["injection_detected", "key_auto_blocked"]',
                        signing_secret TEXT NOT NULL,
                        is_active INTEGER NOT NULL DEFAULT 1,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_webhooks_user ON webhooks(user_id);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS webhook_deliveries (
                        id TEXT PRIMARY KEY,
                        webhook_id TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
                        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                        event_type TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        attempt_count INTEGER NOT NULL DEFAULT 0,
                        max_attempts INTEGER NOT NULL DEFAULT 4,
                        status TEXT NOT NULL DEFAULT 'pending',
                        last_attempt_at TEXT,
                        next_retry_at TEXT,
                        response_status_code INTEGER,
                        error_message TEXT,
                        created_at TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_wh_deliveries_hook ON webhook_deliveries(webhook_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_wh_deliveries_user ON webhook_deliveries(user_id);")
                cur.execute("CREATE INDEX IF NOT EXISTS idx_wh_deliveries_status ON webhook_deliveries(status);")

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS api_key_block_events (
                        id TEXT PRIMARY KEY,
                        api_key_id TEXT NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
                        event_type TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        timestamp TEXT NOT NULL
                    );
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_block_events_key ON api_key_block_events(api_key_id);")

                cur.execute(
                    "INSERT INTO platform_schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (3, datetime.now(timezone.utc).isoformat(), "Add API keys, usage, webhooks, deliveries, block events"),
                )
                self._conn.commit()

            if current_version < 4:
                # Migration 4: Pro User Profile columns (username, avatar_data, role_title, bio, theme_preference)
                cur.execute("PRAGMA table_info(users);")
                columns = [row[1] for row in cur.fetchall()]

                if "username" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN username TEXT;")
                if "avatar_data" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN avatar_data TEXT;")
                if "role_title" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN role_title TEXT DEFAULT 'Security Analyst';")
                if "bio" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN bio TEXT DEFAULT '';")
                if "theme_preference" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN theme_preference TEXT DEFAULT 'dark';")

                cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username) WHERE username IS NOT NULL;")

                # Populate unique usernames for any existing users
                cur.execute("SELECT id, email FROM users WHERE username IS NULL OR username = '';")
                existing_users = cur.fetchall()
                for u in existing_users:
                    uid = u["id"]
                    email = u["email"] or "user"
                    prefix = re.sub(r"[^a-zA-Z0-9_.-]", "", email.split("@")[0].lower())
                    if len(prefix) < 3:
                        prefix = f"user_{prefix}"
                    prefix = prefix[:24]
                    cand = prefix
                    counter = 1
                    while True:
                        cur.execute("SELECT 1 FROM users WHERE username = ? AND id != ?;", (cand, uid))
                        if not cur.fetchone():
                            break
                        cand = f"{prefix[:20]}_{counter}"
                        counter += 1
                    cur.execute("UPDATE users SET username = ? WHERE id = ?;", (cand, uid))

                cur.execute(
                    "INSERT INTO platform_schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (4, datetime.now(timezone.utc).isoformat(), "Add Pro profile columns: username, avatar_data, role_title, bio, theme_preference"),
                )
                self._conn.commit()

            if current_version < 5:
                # Migration 5: Enterprise Settings columns (organization, timezone, language_preference, preferences_json)
                cur.execute("PRAGMA table_info(users);")
                columns = [row[1] for row in cur.fetchall()]

                if "organization" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN organization TEXT DEFAULT '';")
                if "timezone" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN timezone TEXT DEFAULT 'Asia/Dhaka';")
                if "language_preference" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN language_preference TEXT DEFAULT 'en';")
                if "preferences_json" not in columns:
                    cur.execute("ALTER TABLE users ADD COLUMN preferences_json TEXT DEFAULT '{}';")

                cur.execute(
                    "INSERT INTO platform_schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (5, datetime.now(timezone.utc).isoformat(), "Add Enterprise settings columns: organization, timezone, language_preference, preferences_json"),
                )
                self._conn.commit()

            if current_version < 6:
                # Migration 6: Enterprise API Key Governance (allowed_origins, allowed_ips, scopes, default_mode)
                cur.execute("PRAGMA table_info(api_keys);")
                columns = [row[1] for row in cur.fetchall()]

                if "allowed_origins" not in columns:
                    cur.execute("ALTER TABLE api_keys ADD COLUMN allowed_origins TEXT DEFAULT '';")
                if "allowed_ips" not in columns:
                    cur.execute("ALTER TABLE api_keys ADD COLUMN allowed_ips TEXT DEFAULT '';")
                if "scopes" not in columns:
                    cur.execute("ALTER TABLE api_keys ADD COLUMN scopes TEXT DEFAULT 'defend:input,defend:output,defend:batch';")
                if "default_mode" not in columns:
                    cur.execute("ALTER TABLE api_keys ADD COLUMN default_mode TEXT DEFAULT 'strict';")

                cur.execute(
                    "INSERT INTO platform_schema_version (version, applied_at, description) VALUES (?, ?, ?);",
                    (6, datetime.now(timezone.utc).isoformat(), "Add Enterprise API Key Governance: allowed_origins, allowed_ips, scopes, default_mode"),
                )
                self._conn.commit()

    def close(self) -> None:
        """Close database connection safely."""
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass


_GLOBAL_PLATFORM_DB: PlatformDatabase | None = None
_PLATFORM_DB_LOCK = threading.Lock()


def get_platform_db(db_path: str | Path | None = None) -> PlatformDatabase:
    """Return runtime singleton platform database instance."""
    global _GLOBAL_PLATFORM_DB
    with _PLATFORM_DB_LOCK:
        if _GLOBAL_PLATFORM_DB is None or db_path is not None:
            _GLOBAL_PLATFORM_DB = PlatformDatabase(db_path=db_path)
        return _GLOBAL_PLATFORM_DB


def reset_platform_db(db: PlatformDatabase | None = None) -> None:
    """Reset platform database singleton (for testing)."""
    global _GLOBAL_PLATFORM_DB
    with _PLATFORM_DB_LOCK:
        if _GLOBAL_PLATFORM_DB is not None and _GLOBAL_PLATFORM_DB is not db:
            _GLOBAL_PLATFORM_DB.close()
        _GLOBAL_PLATFORM_DB = db
