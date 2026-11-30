"""PromptGuard-AI — Enterprise Python Client SDK & Middleware.
Version: 2.0.0 (Production Release)
Zero required external dependencies (uses standard library urllib).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from typing import Any
import urllib.error
import urllib.request

logger = logging.getLogger("promptguard.client")


class PromptGuardError(Exception):
    """Base exception for PromptGuard API client errors."""


class PromptGuardBlockedError(PromptGuardError):
    """Raised when an input or output prompt is rejected by firewall policy."""

    def __init__(self, message: str, decision_data: dict[str, Any]) -> None:
        super().__init__(message)
        self.decision_data = decision_data


class PromptGuardClient:
    """Official enterprise Python client for PromptGuard LLM Firewall."""

    def __init__(
        self,
        api_key: str,
        endpoint: str = "http://localhost:8000",
        default_mode: str = "strict",
        timeout: float = 5.0,
        fail_open: bool = False,
    ) -> None:
        if not api_key:
            raise ValueError("api_key must be non-empty string.")
        self.api_key = api_key.strip()
        self.endpoint = endpoint.rstrip("/")
        self.default_mode = default_mode
        self.timeout = timeout
        self.fail_open = fail_open

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.endpoint}{path}"
        data_bytes = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data_bytes,
            headers={
                "Content-Type": "application/json",
                "X-API-Key": self.api_key,
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": "PromptGuard-Python-SDK/2.0.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp_bytes = resp.read()
                return json.loads(resp_bytes.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                err_json = json.loads(err_body)
            except Exception:
                err_json = {"error": err_body}

            if exc.code == 413:
                raise PromptGuardError("Prompt payload exceeds 64KB firewall ceiling.") from exc
            if exc.code == 403:
                raise PromptGuardBlockedError(
                    f"PromptGuard rejected request (HTTP 403): {err_json.get('error', 'Blocked')}",
                    decision_data=err_json,
                ) from exc
            raise PromptGuardError(f"PromptGuard HTTP {exc.code}: {err_json.get('error', exc.reason)}") from exc
        except Exception as exc:
            if self.fail_open:
                logger.warning("PromptGuard connection failure (fail_open active): %s", exc)
                return {
                    "allowed": True,
                    "decision": "ALLOW",
                    "safe_prompt": payload.get("prompt") or payload.get("response_text"),
                    "threat_category": "FAIL_OPEN_FALLBACK",
                    "signals": [str(exc)],
                }
            raise PromptGuardError(f"PromptGuard network unreachable: {exc}") from exc

    def defend(
        self,
        prompt: str,
        mode: str | None = None,
        threshold: float | None = None,
        app_id: str | None = None,
        source_ip: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Inspect and guard user prompt against prompt injections and jailbreaks."""
        payload: dict[str, Any] = {
            "prompt": prompt,
            "mode": mode or self.default_mode,
            "metadata": metadata or {},
        }
        if threshold is not None:
            payload["threshold"] = threshold
        if app_id:
            payload["app_id"] = app_id
        if source_ip:
            payload["source_ip"] = source_ip
        return self._post("/api/v1/defend", payload)

    def defend_batch(
        self,
        items: list[dict[str, str]],
        mode: str | None = None,
    ) -> dict[str, Any]:
        """Inspect multiple prompts in a single batch call (max 50 items)."""
        payload = {
            "items": items,
            "mode": mode or self.default_mode,
        }
        return self._post("/api/v1/defend/batch", payload)

    def defend_output(
        self,
        response_text: str,
        mode: str | None = None,
        redact_pii: bool = True,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Guard outgoing model output against secret leakage, PII exposure, and XSS."""
        payload = {
            "response_text": response_text,
            "mode": mode or self.default_mode,
            "redact_pii": redact_pii,
            "metadata": metadata or {},
        }
        return self._post("/api/v1/defend/output", payload)

    @staticmethod
    def verify_webhook_signature(
        signing_secret: str,
        payload_json: str,
        sig_header: str,
        max_drift_seconds: int = 300,
    ) -> bool:
        """Verify authenticity and freshness of an incoming PromptGuard security webhook."""
        if not signing_secret or not payload_json or not sig_header:
            return False

        try:
            parts = dict(item.split("=", 1) for item in sig_header.split(","))
            ts_str = parts.get("t")
            v1_sig = parts.get("v1")
            if not ts_str or not v1_sig:
                return False

            timestamp = int(ts_str)
            now = int(time.time())
            if abs(now - timestamp) > max_drift_seconds:
                return False

            sig_payload = f"{timestamp}.{payload_json}".encode("utf-8")
            expected_sig = hmac.new(
                signing_secret.encode("utf-8"),
                sig_payload,
                hashlib.sha256,
            ).hexdigest()

            return hmac.compare_digest(v1_sig, expected_sig)
        except Exception:
            return False
