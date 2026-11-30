"""PromptGuard-AI Python Client Library.

Zero mandatory external dependencies (uses standard library urllib.request with optional httpx support).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any
import urllib.error
import urllib.request


class PromptGuardError(Exception):
    """Base exception for PromptGuard API errors."""

    def __init__(self, message: str, status_code: int | None = None, error_code: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


class PromptGuardRateLimitError(PromptGuardError):
    """Raised when the client exceeds the tier rate limit."""

    def __init__(self, message: str, retry_after: int = 60) -> None:
        super().__init__(message, status_code=429, error_code="rate_limit_exceeded")
        self.retry_after = retry_after


class PromptGuardAutoBlockedError(PromptGuardError):
    """Raised when the API key has been auto-blocked due to abusive threat floods."""

    def __init__(self, message: str, reason: str | None = None) -> None:
        super().__init__(message, status_code=403, error_code="key_auto_blocked")
        self.reason = reason


@dataclass
class ScanResult:
    """Detection verdict and threat analytics returned by /api/v1/scan."""

    scan_id: str
    action: str  # "ALLOW", "BLOCK", "REVIEW"
    risk_score: float
    severity: str  # "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    threat_category: str | None
    reasons: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    timestamp: str = ""

    @property
    def is_blocked(self) -> bool:
        """Return True if the prompt injection policy blocked this input."""
        return self.action == "BLOCK"

    @property
    def is_flagged(self) -> bool:
        """Return True if the prompt was flagged for review or blocked."""
        return self.action in ("BLOCK", "REVIEW")


class PromptGuardClient:
    """Client for scanning prompts and interacting with the PromptGuard-AI platform."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "http://localhost:8000",
        timeout: float = 10.0,
    ) -> None:
        if not api_key or not isinstance(api_key, str):
            raise ValueError("api_key must be a non-empty string.")
        self.api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def scan(
        self,
        prompt: str,
        session_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ScanResult:
        """Analyze a prompt for prompt injection and jailbreak threats."""
        if not prompt or not isinstance(prompt, str):
            raise ValueError("prompt must be a non-empty string.")

        url = f"{self.base_url}/api/v1/scan"
        payload = {
            "prompt": prompt,
            "session_id": session_id,
            "metadata": metadata or {},
        }
        body_bytes = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "User-Agent": "PromptGuard-Python-SDK/2.0",
            },
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp_bytes = resp.read()
                data = json.loads(resp_bytes.decode("utf-8"))
                return ScanResult(
                    scan_id=data.get("scan_id", ""),
                    action=data.get("action", "ALLOW"),
                    risk_score=float(data.get("risk_score", 0.0)),
                    severity=data.get("severity", "INFO"),
                    threat_category=data.get("threat_category"),
                    reasons=data.get("reasons", []),
                    latency_ms=float(data.get("latency_ms", 0.0)),
                    timestamp=data.get("timestamp", ""),
                )
        except urllib.error.HTTPError as err:
            err_body = err.read().decode("utf-8")
            err_data: dict[str, Any] = {}
            try:
                err_data = json.loads(err_body)
            except Exception:
                pass

            err_code = err_data.get("code")
            err_msg = err_data.get("error", err.reason)

            if err.code == 429:
                retry_after = int(err_data.get("retry_after", 60))
                raise PromptGuardRateLimitError(err_msg, retry_after=retry_after) from err
            elif err.code == 403 and err_code == "key_auto_blocked":
                raise PromptGuardAutoBlockedError(err_msg, reason=err_data.get("reason")) from err
            else:
                raise PromptGuardError(err_msg, status_code=err.code, error_code=err_code) from err
        except Exception as exc:
            raise PromptGuardError(f"Network error communicating with PromptGuard API: {exc}") from exc

    def is_injection(self, prompt: str) -> bool:
        """Convenience method returning True if prompt is identified as a blocked injection."""
        return self.scan(prompt).is_blocked
