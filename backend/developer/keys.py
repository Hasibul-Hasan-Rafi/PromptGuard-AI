"""API Key Cryptography, Tiered Rate Limiting & Auto-Block Defense.

Phase 3 implementation:
- Cryptographically secure API keys (pg_live_... and pg_test_...).
- Never stores plaintext keys: stores keyed HMAC-SHA256 digest + non-secret prefix.
- Verification uses constant-time hmac.compare_digest.
- Scoped permissions, tiered rate limits (free, pro, enterprise), expiration, last_used_at, and request_count tracking.
- Sliding-window tiered rate limiter returning X-RateLimit-* and Retry-After headers.
- Policy-driven Auto-Block: automatically isolates abusive keys upon repeated injection floods.
- Manual unblock management via Developer Portal.
- Zero logging of keys or Authorization headers.
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from typing import Any

from backend.auth.db import get_platform_db

logger = logging.getLogger("promptguard.developer.keys")

KEY_PREFIX_LIVE = "pg_live_"
KEY_PREFIX_TEST = "pg_test_"

# Tier configurations: requests per 60-second window and burst ceiling
TIER_POLICIES: dict[str, dict[str, int]] = {
    "free": {"rpm": 60, "burst": 10},
    "pro": {"rpm": 600, "burst": 50},
    "enterprise": {"rpm": 3000, "burst": 200},
}

# Auto-Block thresholds: attacks within sliding window that trigger isolation
AUTO_BLOCK_ATTACK_THRESHOLD = 10
AUTO_BLOCK_WINDOW_SECONDS = 300  # 5 minutes


def _get_api_key_salt() -> str:
    """Retrieve secret salt for keyed API key digests."""
    return os.environ.get(
        "PROMPTGUARD_API_KEY_SALT",
        "promptguard_enterprise_platform_key_salt_v1_secure",
    )


def hash_api_key(raw_key: str) -> str:
    """Compute keyed HMAC-SHA256 digest of raw API key for zero-plaintext storage."""
    salt = _get_api_key_salt()
    clean_key = raw_key.strip()
    return hmac.new(salt.encode("utf-8"), clean_key.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_api_key(key_type: str = "live") -> tuple[str, str, str]:
    """Generate (raw_key, non_secret_prefix, key_hash).

    Raw key is shown ONCE to the user at creation time and never stored.
    """
    prefix_tag = KEY_PREFIX_LIVE if key_type.lower() == "live" else KEY_PREFIX_TEST
    random_entropy = secrets.token_hex(24)  # 48 hex characters = 192 bits of entropy
    raw_key = f"{prefix_tag}{random_entropy}"
    prefix = raw_key[:16]  # e.g., 'pg_live_3f1a2b3c'
    key_hash = hash_api_key(raw_key)
    return raw_key, prefix, key_hash


class TieredRateLimiter:
    """Thread-safe sliding-window rate limiter enforcing per-tier API key quotas."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # key_id -> deque of request timestamps (float seconds)
        self._requests: dict[str, deque[float]] = defaultdict(deque)

    def check_rate_limit(
        self,
        api_key_id: str,
        tier: str = "free",
    ) -> tuple[bool, int, int, int, int]:
        """Evaluate rate limit for a key.

        Returns:
            (allowed: bool, limit: int, remaining: int, reset_epoch: int, retry_after: int)
        """
        now = time.time()
        window_start = now - 60.0
        policy = TIER_POLICIES.get(tier.lower(), TIER_POLICIES["free"])
        rpm_limit = policy["rpm"]

        with self._lock:
            q = self._requests[api_key_id]
            # Prune events older than window
            while q and q[0] <= window_start:
                q.popleft()

            current_count = len(q)
            reset_epoch = int(now + 60.0) if not q else int(q[0] + 60.0)

            if current_count >= rpm_limit:
                retry_after = max(1, int(reset_epoch - now))
                return False, rpm_limit, 0, reset_epoch, retry_after

            # Record this valid request
            q.append(now)
            remaining = max(0, rpm_limit - (current_count + 1))
            return True, rpm_limit, remaining, reset_epoch, 0

    def reset_key(self, api_key_id: str) -> None:
        """Clear rate limit window for test or administrative purposes."""
        with self._lock:
            if api_key_id in self._requests:
                del self._requests[api_key_id]


class AutoBlockTracker:
    """Tracks abusive attack floods and triggers policy-driven Auto-Block."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # key_id -> deque of attack timestamps (float seconds)
        self._attack_events: dict[str, deque[float]] = defaultdict(deque)

    def record_attack(self, api_key_id: str) -> bool:
        """Record an injection/attack detection. Returns True if threshold breached (auto-block triggered)."""
        now = time.time()
        window_start = now - AUTO_BLOCK_WINDOW_SECONDS

        with self._lock:
            q = self._attack_events[api_key_id]
            while q and q[0] <= window_start:
                q.popleft()

            q.append(now)
            if len(q) >= AUTO_BLOCK_ATTACK_THRESHOLD:
                # Threshold reached! Trigger auto-block in DB
                self._apply_auto_block(api_key_id, reason=f"Repeated attack flood: {len(q)} high-severity injections detected in 5 minutes")
                q.clear()
                return True
            return False

    def _apply_auto_block(self, api_key_id: str, reason: str) -> None:
        """Isolate key in database and log block event."""
        db = get_platform_db()
        now_iso = datetime.now(timezone.utc).isoformat()
        with db._lock:
            cur = db._cursor()
            cur.execute(
                """
                UPDATE api_keys
                SET is_auto_blocked = 1, auto_blocked_at = ?, auto_blocked_reason = ?
                WHERE id = ?;
                """,
                (now_iso, reason, api_key_id),
            )
            event_id = secrets.token_hex(16)
            cur.execute(
                """
                INSERT INTO api_key_block_events (id, api_key_id, event_type, reason, actor, timestamp)
                VALUES (?, ?, 'auto_blocked', ?, 'system_auto_block', ?);
                """,
                (event_id, api_key_id, reason, now_iso),
            )
            db._conn.commit()
            logger.warning("AUTO-BLOCK: API key %s blocked due to threat flood: %s", api_key_id, reason)

    def manual_unblock(self, api_key_id: str, actor_id: str, reason: str = "Administrator unblock") -> bool:
        """Clear auto-block state and record unblock event."""
        db = get_platform_db()
        now_iso = datetime.now(timezone.utc).isoformat()
        with db._lock:
            cur = db._cursor()
            cur.execute(
                """
                UPDATE api_keys
                SET is_auto_blocked = 0, auto_blocked_at = NULL, auto_blocked_reason = NULL
                WHERE id = ?;
                """,
                (api_key_id,),
            )
            if cur.rowcount > 0:
                event_id = secrets.token_hex(16)
                cur.execute(
                    """
                    INSERT INTO api_key_block_events (id, api_key_id, event_type, reason, actor, timestamp)
                    VALUES (?, ?, 'manually_unblocked', ?, ?, ?);
                    """,
                    (event_id, api_key_id, reason, f"user:{actor_id}", now_iso),
                )
                db._conn.commit()
                with self._lock:
                    if api_key_id in self._attack_events:
                        del self._attack_events[api_key_id]
                logger.info("UNBLOCK: API key %s unblocked by user %s", api_key_id, actor_id)
                return True
            return False


# Global singletons
_GLOBAL_RATE_LIMITER = TieredRateLimiter()
_GLOBAL_AUTO_BLOCK_TRACKER = AutoBlockTracker()


def get_tiered_rate_limiter() -> TieredRateLimiter:
    return _GLOBAL_RATE_LIMITER


def get_auto_block_tracker() -> AutoBlockTracker:
    return _GLOBAL_AUTO_BLOCK_TRACKER


def verify_api_key(
    raw_key: str,
    client_ip: str | None = None,
    origin: str | None = None,
    required_scope: str | None = None,
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Verify raw API key from Authorization or X-API-Key header with IP, Origin and Scope security governance.

    Returns:
        (is_valid: bool, key_row: dict | None, rejection_code: str | None)
    """
    if not raw_key or not (raw_key.startswith(KEY_PREFIX_LIVE) or raw_key.startswith(KEY_PREFIX_TEST)):
        return False, None, "invalid_key_format"

    computed_hash = hash_api_key(raw_key)
    prefix_hint = raw_key[:16]

    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, user_id, name, key_prefix, key_hash, key_type, tier, scopes,
                   request_count, last_used_at, expires_at, is_active,
                   is_auto_blocked, auto_blocked_at, auto_blocked_reason, revoked_at,
                   allowed_origins, allowed_ips, default_mode
            FROM api_keys
            WHERE key_prefix = ?;
            """,
            (prefix_hint,),
        )
        candidates = cur.fetchall()

    if not candidates:
        return False, None, "key_not_found"

    matching_key: dict[str, Any] | None = None
    for cand in candidates:
        # Constant-time comparison prevents timing analysis attacks
        if hmac.compare_digest(cand["key_hash"], computed_hash):
            matching_key = dict(cand)
            break

    if not matching_key:
        return False, None, "invalid_key"

    # 1. Check revocation / active status
    if not matching_key.get("is_active") or matching_key.get("revoked_at") is not None:
        return False, matching_key, "key_revoked"

    # 2. Check expiration
    if matching_key.get("expires_at"):
        try:
            exp = datetime.fromisoformat(matching_key["expires_at"])
            if datetime.now(timezone.utc) > exp:
                return False, matching_key, "key_expired"
        except Exception:
            pass

    # 3. Check auto-block
    if matching_key.get("is_auto_blocked"):
        return False, matching_key, "key_auto_blocked"

    # 4. Check IP / CIDR Whitelist
    if client_ip:
        allowed_ips_raw = (matching_key.get("allowed_ips") or "").strip()
        if allowed_ips_raw and allowed_ips_raw != "*":
            caller_ip = client_ip.strip()
            allowed_networks = []
            for ip_entry in allowed_ips_raw.split(","):
                ip_entry = ip_entry.strip()
                if not ip_entry:
                    continue
                try:
                    allowed_networks.append(ipaddress.ip_network(ip_entry, strict=False))
                except ValueError:
                    pass
            if allowed_networks:
                try:
                    caller_ip_obj = ipaddress.ip_address(caller_ip)
                    if not any(caller_ip_obj in net for net in allowed_networks):
                        return False, matching_key, "ip_not_allowed"
                except ValueError:
                    return False, matching_key, "ip_not_allowed"

    # 5. Check Origin Whitelist
    if origin:
        allowed_origins_raw = (matching_key.get("allowed_origins") or "").strip()
        clean_origin = origin.strip().rstrip("/")
        # Chrome extensions are always permitted; otherwise verify allowed_origins
        if not clean_origin.startswith("chrome-extension://") and allowed_origins_raw and allowed_origins_raw != "*":
            allowed_origins_list = [o.strip().rstrip("/") for o in allowed_origins_raw.split(",") if o.strip()]
            if clean_origin not in allowed_origins_list:
                return False, matching_key, "origin_not_allowed"

    # 6. Check Scope Enforcement
    if required_scope:
        raw_scopes = matching_key.get("scopes") or ""
        parsed_scopes: set[str] = set()
        if isinstance(raw_scopes, list):
            parsed_scopes = {str(s).strip() for s in raw_scopes}
        elif isinstance(raw_scopes, str):
            clean_s = raw_scopes.strip()
            if clean_s.startswith("["):
                try:
                    loaded = json.loads(clean_s)
                    if isinstance(loaded, list):
                        parsed_scopes = {str(s).strip() for s in loaded}
                except Exception:
                    parsed_scopes = {s.strip() for s in clean_s.split(",") if s.strip()}
            else:
                parsed_scopes = {s.strip() for s in clean_s.split(",") if s.strip()}

        # Backward compatibility: "scan" implies "defend:input"
        if "scan" in parsed_scopes:
            parsed_scopes.add("defend:input")

        if "*" not in parsed_scopes and required_scope not in parsed_scopes:
            return False, matching_key, "insufficient_scope"

    return True, matching_key, None


def record_api_key_usage(
    api_key_id: str,
    endpoint: str,
    status_code: int,
    action_taken: str,
    risk_score: float,
    threat_category: str | None,
    latency_ms: float,
) -> None:
    """Record usage metric in background without logging raw prompt data (GDPR/Privacy)."""
    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    usage_id = secrets.token_hex(16)

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            INSERT INTO api_key_usage (
                id, api_key_id, timestamp, endpoint, status_code,
                action_taken, risk_score, threat_category, latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                usage_id,
                api_key_id,
                now_iso,
                endpoint,
                status_code,
                action_taken,
                float(risk_score),
                threat_category,
                float(latency_ms),
            ),
        )
        # Update last_used_at and increment request_count
        cur.execute(
            """
            UPDATE api_keys
            SET request_count = request_count + 1, last_used_at = ?
            WHERE id = ?;
            """,
            (now_iso, api_key_id),
        )
        db._conn.commit()
