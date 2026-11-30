"""API hardening, constant-time API-key authentication, and in-memory rate limiting.

Phase 31 implementation for PromptGuard-AI:
- Thread-safe, bounded, in-process sliding-window rate limiter per client IP.
- Constant-time API key verification via hmac.compare_digest.
- Enforces fail-closed authentication on privileged endpoints when PROMPTGUARD_API_KEY is configured.
- Preserves backward compatibility for legacy public detection routes.
- Zero secret logging or reflection.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hmac
import os
import threading
import time
from typing import Any

API_KEY_ENV_VAR = "PROMPTGUARD_API_KEY"
DEFAULT_RATE_LIMIT_REQUESTS = int(os.environ.get("PROMPTGUARD_RATE_LIMIT_REQUESTS", "1000"))
DEFAULT_RATE_LIMIT_WINDOW_SECONDS = 60
MAX_TRACKED_CLIENT_IPS = 10000


class APIKeyAuthenticator:
    """Constant-time API key validator for privileged endpoints."""

    def __init__(self, expected_key: str | None = None) -> None:
        if expected_key is not None:
            self._expected_key = expected_key.strip()
        else:
            self._expected_key = os.environ.get(API_KEY_ENV_VAR, "").strip()

    @property
    def is_configured(self) -> bool:
        """Return True if an API key requirement is configured."""
        return bool(self._expected_key)

    def extract_key_from_headers(self, headers: Any) -> str | None:
        """Extract API key from X-API-Key or Authorization: Bearer <key>."""
        # 1. Try X-API-Key
        x_key = headers.get("X-API-Key")
        if x_key:
            return x_key.strip()

        # 2. Try Authorization: Bearer <token>
        auth = headers.get("Authorization")
        if auth:
            parts = auth.strip().split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                return parts[1].strip()

        return None

    def _has_proxy_headers(self, headers: Any) -> bool:
        """Detect presence of proxy forwarding headers indicating an upstream intermediary."""
        if headers is None:
            return False
        proxy_keys = ("x-forwarded-for", "x-real-ip", "forwarded")
        if hasattr(headers, "get"):
            for k in proxy_keys:
                val = headers.get(k) or headers.get(k.title())
                if val and str(val).strip():
                    return True
        if hasattr(headers, "items"):
            for k, v in headers.items():
                if str(k).lower().strip() in proxy_keys and v and str(v).strip():
                    return True
        return False

    def authenticate_request(
        self,
        headers: Any,
        client_ip: str = "127.0.0.1",
    ) -> tuple[bool, str]:
        """Verify API key in request headers using constant-time comparison.

        Returns:
            (is_authenticated, reason_code)
        """
        strict_auth = os.environ.get("PROMPTGUARD_STRICT_AUTH", "").lower().strip() in ("1", "true", "yes")
        has_proxy = self._has_proxy_headers(headers)

        if not self.is_configured:
            # When unconfigured in environment, allow local loopback requests in dev mode
            # ONLY if no proxy headers are present and strict auth is disabled
            if not strict_auth and not has_proxy and client_ip in ("127.0.0.1", "::1", "localhost"):
                return True, "LOCAL_DEV_LOOPBACK_ALLOWED"
            return False, "AUTH_NOT_CONFIGURED_REMOTE_BLOCKED"

        provided = self.extract_key_from_headers(headers)
        if not provided:
            return False, "MISSING_API_KEY"

        # Constant-time comparison
        is_valid = hmac.compare_digest(
            provided.encode("utf-8"),
            self._expected_key.encode("utf-8"),
        )
        if is_valid:
            return True, "AUTHENTICATED"
        return False, "INVALID_API_KEY"


@dataclass
class _ClientRateRecord:
    timestamps: deque[float]
    last_seen: float


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter per client IP with bounded memory."""

    def __init__(
        self,
        requests_per_window: int = DEFAULT_RATE_LIMIT_REQUESTS,
        window_seconds: int = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
        max_clients: int = MAX_TRACKED_CLIENT_IPS,
    ) -> None:
        self.requests_per_window = max(1, requests_per_window)
        self.window_seconds = max(1, window_seconds)
        self.max_clients = max(100, min(max_clients, 50000))
        self._lock = threading.Lock()
        self._clients: dict[str, _ClientRateRecord] = {}

    def is_allowed(self, client_ip: str) -> tuple[bool, int]:
        """Check if client IP is within rate limits.

        Returns:
            (allowed: bool, retry_after_seconds: int)
        """
        clean_ip = str(client_ip).strip() or "127.0.0.1"
        now = time.monotonic()

        with self._lock:
            # 1. Periodically evict stale clients if table grows too large
            if len(self._clients) >= self.max_clients:
                self._evict_stale_clients(now)

            # 2. Get or create record
            rec = self._clients.get(clean_ip)
            if rec is None:
                rec = _ClientRateRecord(
                    timestamps=deque(),
                    last_seen=now,
                )
                self._clients[clean_ip] = rec

            rec.last_seen = now

            # 3. Purge timestamps older than the window
            cutoff = now - self.window_seconds
            while rec.timestamps and rec.timestamps[0] <= cutoff:
                rec.timestamps.popleft()

            # 4. Check limit
            if len(rec.timestamps) >= self.requests_per_window:
                oldest = rec.timestamps[0]
                retry_after = max(1, int(oldest + self.window_seconds - now) + 1)
                return False, retry_after

            # 5. Allow and record
            rec.timestamps.append(now)
            return True, 0

    def _evict_stale_clients(self, now: float) -> None:
        """Evict clients inactive for longer than 2 windows to keep memory bounded."""
        cutoff = now - (self.window_seconds * 2)
        stale_keys = [
            ip for ip, rec in self._clients.items()
            if rec.last_seen < cutoff
        ]
        for ip in stale_keys:
            self._clients.pop(ip, None)

    def reset(self) -> None:
        """Reset rate limiter state (for tests)."""
        with self._lock:
            self._clients.clear()

    def is_reachable(self) -> bool:
        """In-memory rate limiter is always available locally."""
        return True


class RedisUnavailableError(Exception):
    """Raised when Redis is unreachable or returns an error, triggering HTTP 503 fail-closed."""


class RedisRateLimiter:
    """Thread-safe, multi-worker Redis sliding-window rate limiter per client IP.

    Enforces fail-closed behavior: raises RedisUnavailableError if the Redis server
    is unreachable, down, or fails to execute commands. Silent fallback to in-memory
    enforcement is strictly prohibited.
    """

    def __init__(
        self,
        redis_client: Any = None,
        host: str | None = None,
        port: int | None = None,
        db: int = 0,
        requests_per_window: int = DEFAULT_RATE_LIMIT_REQUESTS,
        window_seconds: int = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
        key_prefix: str = "pg:ratelimit:",
    ) -> None:
        self.requests_per_window = max(1, requests_per_window)
        self.window_seconds = max(1, window_seconds)
        self.key_prefix = key_prefix
        self.host = host or os.environ.get("PROMPTGUARD_REDIS_HOST", "127.0.0.1")
        self.port = port or int(os.environ.get("PROMPTGUARD_REDIS_PORT", "6379"))
        self.db = db

        if redis_client is not None:
            self._redis = redis_client
        else:
            try:
                import redis
                self._redis = redis.Redis(
                    host=self.host,
                    port=self.port,
                    db=self.db,
                    socket_timeout=1.0,
                    socket_connect_timeout=1.0,
                    decode_responses=True,
                )
            except Exception as err:
                self._redis = None
                self._init_error = err

    def is_allowed(self, client_ip: str) -> tuple[bool, int]:
        """Check if client IP is within rate limits using atomic Redis sliding window.

        Returns:
            (allowed: bool, retry_after_seconds: int)
        Raises:
            RedisUnavailableError: If Redis connection or command fails (fail-closed).
        """
        if self._redis is None:
            raise RedisUnavailableError("Redis client is not available or failed to initialize.")

        clean_ip = str(client_ip).strip() or "127.0.0.1"
        key = f"{self.key_prefix}{clean_ip}"
        now = time.time()
        cutoff = now - self.window_seconds
        member = f"{now}:{time.perf_counter()}"

        try:
            pipe = self._redis.pipeline()
            pipe.zremrangebyscore(key, "-inf", cutoff)
            pipe.zadd(key, {member: now})
            pipe.zcard(key)
            pipe.expire(key, self.window_seconds * 2)
            results = pipe.execute()
            count = int(results[2])

            if count > self.requests_per_window:
                oldest_members = self._redis.zrange(key, 0, 0, withscores=True)
                if oldest_members:
                    oldest_ts = float(oldest_members[0][1])
                    retry_after = max(1, int(oldest_ts + self.window_seconds - now) + 1)
                else:
                    retry_after = self.window_seconds
                return False, retry_after

            return True, 0
        except Exception as exc:
            raise RedisUnavailableError(f"Redis rate limiter failed: {exc}") from exc

    def reset(self) -> None:
        """Reset rate limiter state for tests."""
        if self._redis is None:
            return
        try:
            keys = self._redis.keys(f"{self.key_prefix}*")
            if keys:
                self._redis.delete(*keys)
        except Exception:
            pass

    def is_reachable(self) -> bool:
        """Check if Redis backend responds to ping."""
        if self._redis is None:
            return False
        try:
            return bool(self._redis.ping())
        except Exception:
            return False


# Global runtime singletons
_GLOBAL_AUTHENTICATOR = APIKeyAuthenticator()
_GLOBAL_IN_MEMORY_RATE_LIMITER = InMemoryRateLimiter()
_GLOBAL_REDIS_RATE_LIMITER: RedisRateLimiter | None = None
_ACTIVE_RATE_LIMITER: InMemoryRateLimiter | RedisRateLimiter = _GLOBAL_IN_MEMORY_RATE_LIMITER


def get_global_authenticator() -> APIKeyAuthenticator:
    """Return runtime API key authenticator singleton."""
    return _GLOBAL_AUTHENTICATOR


def set_global_authenticator(auth: APIKeyAuthenticator | None = None) -> None:
    """Set or reset runtime API key authenticator singleton (used for testing)."""
    global _GLOBAL_AUTHENTICATOR
    _GLOBAL_AUTHENTICATOR = auth if auth is not None else APIKeyAuthenticator()


def get_global_rate_limiter() -> InMemoryRateLimiter | RedisRateLimiter:
    """Return runtime rate limiter singleton."""
    global _ACTIVE_RATE_LIMITER
    backend = os.environ.get("PROMPTGUARD_RATE_LIMITER_BACKEND", "").lower().strip()
    if backend == "redis" and not isinstance(_ACTIVE_RATE_LIMITER, RedisRateLimiter):
        _ACTIVE_RATE_LIMITER = get_redis_rate_limiter()
    return _ACTIVE_RATE_LIMITER


def set_global_rate_limiter(limiter: InMemoryRateLimiter | RedisRateLimiter) -> None:
    """Set the active runtime rate limiter (used for testing or runtime reconfiguration)."""
    global _ACTIVE_RATE_LIMITER
    _ACTIVE_RATE_LIMITER = limiter


def get_redis_rate_limiter(
    redis_client: Any = None,
    host: str | None = None,
    port: int | None = None,
) -> RedisRateLimiter:
    """Return or create a Redis-backed rate limiter singleton."""
    global _GLOBAL_REDIS_RATE_LIMITER
    if _GLOBAL_REDIS_RATE_LIMITER is None or redis_client is not None:
        _GLOBAL_REDIS_RATE_LIMITER = RedisRateLimiter(
            redis_client=redis_client,
            host=host,
            port=port,
        )
    return _GLOBAL_REDIS_RATE_LIMITER
