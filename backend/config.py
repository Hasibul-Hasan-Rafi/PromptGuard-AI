"""Centralized environment configuration and startup validation for PromptGuard-AI.

Phase 1 implementation:
- Validates runtime environment configuration.
- Fails fast on malformed values (e.g. invalid port numbers).
- Emits structured warnings for missing optional/future-feature variables.
- NEVER blocks startup of existing core features when new-feature variables are absent.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger("promptguard.config")


def load_dotenv_if_present(env_path: Path | None = None) -> bool:
    """Safely load .env file into os.environ if present without overriding existing variables."""
    try:
        from dotenv import load_dotenv  # type: ignore

        candidates = [
            env_path,
            Path(__file__).resolve().parent.parent / ".env",
            Path.cwd() / ".env",
        ]
        for c in candidates:
            if c and Path(c).is_file():
                load_dotenv(dotenv_path=Path(c), override=False)
                return True
    except Exception:
        pass

    candidates = [
        env_path,
        Path(__file__).resolve().parent.parent / ".env",
        Path.cwd() / ".env",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            try:
                content = Path(c).read_text(encoding="utf-8")
                for line in content.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("export "):
                        line = line[7:].strip()
                    if "=" not in line:
                        continue
                    key, _, val = line.partition("=")
                    key = key.strip()
                    val = val.strip()
                    if not key:
                        continue
                    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                        val = val[1:-1]
                    if key not in os.environ:
                        os.environ[key] = val
                return True
            except Exception as exc:
                logger.warning("Failed to parse .env from %s: %s", c, exc)
    return False


# Auto-load .env at module import
load_dotenv_if_present()


class ConfigurationError(ValueError):
    """Raised when critical configuration values are malformed."""


class AppConfig:
    """Runtime configuration container with validation and defaults."""

    def __init__(self) -> None:
        load_dotenv_if_present()
        self.warnings: list[str] = []
        self._load_and_validate()

    def _load_and_validate(self) -> None:
        # 1. Host and Port
        self.host: str = os.environ.get("PROMPTGUARD_HOST", "0.0.0.0").strip()
        port_raw = os.environ.get("PROMPTGUARD_PORT", "8000").strip()
        try:
            self.port: int = int(port_raw)
            if not (1 <= self.port <= 65535):
                raise ValueError
        except ValueError as err:
            raise ConfigurationError(
                f"Invalid PROMPTGUARD_PORT '{port_raw}'. Must be an integer between 1 and 65535."
            ) from err

        # 2. Database path
        self.db_path: str = os.environ.get(
            "PROMPTGUARD_DB_PATH",
            str(Path(__file__).resolve().parent.parent / "data" / "telemetry.db"),
        ).strip()

        # 3. Authentication & Strict Auth
        self.api_key: str = os.environ.get("PROMPTGUARD_API_KEY", "").strip()
        strict_auth_raw = os.environ.get("PROMPTGUARD_STRICT_AUTH", "").lower().strip()
        self.strict_auth: bool = strict_auth_raw in ("1", "true", "yes")

        # 4. Rate Limiting
        rate_limit_raw = os.environ.get("PROMPTGUARD_RATE_LIMIT_REQUESTS", "1000").strip()
        try:
            self.rate_limit_requests: int = int(rate_limit_raw)
            if self.rate_limit_requests <= 0:
                raise ValueError
        except ValueError as err:
            raise ConfigurationError(
                f"Invalid PROMPTGUARD_RATE_LIMIT_REQUESTS '{rate_limit_raw}'. Must be a positive integer."
            ) from err

        self.rate_limiter_backend: str = (
            os.environ.get("PROMPTGUARD_RATE_LIMITER_BACKEND", "in_memory").lower().strip()
        )
        if self.rate_limiter_backend not in ("in_memory", "redis", ""):
            raise ConfigurationError(
                f"Invalid PROMPTGUARD_RATE_LIMITER_BACKEND '{self.rate_limiter_backend}'. Must be 'in_memory' or 'redis'."
            )
        if not self.rate_limiter_backend:
            self.rate_limiter_backend = "in_memory"

        # 5. Redis settings (if backend is redis)
        self.redis_host: str = os.environ.get("PROMPTGUARD_REDIS_HOST", "127.0.0.1").strip()
        redis_port_raw = os.environ.get("PROMPTGUARD_REDIS_PORT", "6379").strip()
        try:
            self.redis_port: int = int(redis_port_raw)
            if not (1 <= self.redis_port <= 65535):
                raise ValueError
        except ValueError as err:
            raise ConfigurationError(
                f"Invalid PROMPTGUARD_REDIS_PORT '{redis_port_raw}'. Must be between 1 and 65535."
            ) from err

        # 6. CORS allowed origins (default empty list, never "*" with credentials)
        cors_raw = os.environ.get("PROMPTGUARD_CORS_ORIGINS", "").strip()
        if cors_raw:
            self.cors_origins: list[str] = [
                origin.strip() for origin in cors_raw.split(",") if origin.strip()
            ]
        else:
            self.cors_origins = []

        cors_regex_raw = os.environ.get("PROMPTGUARD_CORS_ORIGIN_REGEX", "").strip()
        self.cors_origin_regex: str | None = cors_regex_raw if cors_regex_raw else None

        # 7. Non-blocking checks for optional / upcoming new-feature variables
        self._check_optional_features()

    def _check_optional_features(self) -> None:
        """Inspect upcoming/optional variables and log warnings without blocking startup."""
        if self.strict_auth and not self.api_key:
            msg = "PROMPTGUARD_STRICT_AUTH is enabled but PROMPTGUARD_API_KEY is not set. All privileged requests will be rejected."
            self.warnings.append(msg)
            logger.warning(msg)

        if not self.api_key:
            msg = "PROMPTGUARD_API_KEY is not set. Local loopback mode is enabled for development."
            self.warnings.append(msg)
            logger.info(msg)

        # Check future Phase 2 (Auth) variables: warn only, never block
        jwt_secret = os.environ.get("PROMPTGUARD_JWT_SECRET", "").strip()
        if not jwt_secret:
            self.warnings.append("PROMPTGUARD_JWT_SECRET not configured (required for Phase 2 user sessions).")

        google_client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
        if not google_client_id:
            self.warnings.append("GOOGLE_CLIENT_ID not configured (required for Google OAuth).")

    def to_dict(self) -> dict[str, Any]:
        """Return safe representation of configuration without leaking secrets."""
        return {
            "host": self.host,
            "port": self.port,
            "db_path": self.db_path,
            "api_key_configured": bool(self.api_key),
            "strict_auth": self.strict_auth,
            "rate_limit_requests": self.rate_limit_requests,
            "rate_limiter_backend": self.rate_limiter_backend,
            "redis_host": self.redis_host,
            "redis_port": self.redis_port,
            "cors_origins": list(self.cors_origins),
            "cors_origin_regex": self.cors_origin_regex,
            "warnings_count": len(self.warnings),
        }


_GLOBAL_CONFIG: AppConfig | None = None


def get_config(reload: bool = False) -> AppConfig:
    """Return runtime configuration singleton."""
    global _GLOBAL_CONFIG
    if _GLOBAL_CONFIG is None or reload:
        _GLOBAL_CONFIG = AppConfig()
    return _GLOBAL_CONFIG


def validate_environment() -> AppConfig:
    """Perform startup environment validation and log summary."""
    cfg = get_config(reload=True)
    for warning in cfg.warnings:
        logger.warning("Config Notice: %s", warning)
    return cfg
