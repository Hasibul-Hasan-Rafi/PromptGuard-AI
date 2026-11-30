"""PromptGuard Webhook Signature Verification Utility (Python)."""

from __future__ import annotations

import hashlib
import hmac
import time


def verify_webhook_signature(
    payload: bytes | str,
    signature_header: str,
    secret: str,
    max_drift_seconds: int = 300,
) -> bool:
    """Verify incoming X-PromptGuard-Signature header against raw body payload.

    Args:
        payload: The raw request body as bytes or string.
        signature_header: The value of the X-PromptGuard-Signature HTTP header (e.g. 't=12345,v1=abc...').
        secret: The webhook signing secret ('whsec_...').
        max_drift_seconds: Maximum allowed clock drift in seconds (default: 300 = 5 minutes).

    Returns:
        bool: True if signature is cryptographically valid and within drift threshold.
    """
    if not signature_header or not secret:
        return False

    try:
        parts: dict[str, str] = {}
        for item in signature_header.split(","):
            if "=" in item:
                k, v = item.strip().split("=", 1)
                parts[k] = v

        timestamp_str = parts.get("t")
        v1_signature = parts.get("v1")
        if not timestamp_str or not v1_signature:
            return False

        timestamp = int(timestamp_str)
        now = int(time.time())
        if abs(now - timestamp) > max_drift_seconds:
            return False

        if isinstance(payload, str):
            payload_bytes = payload.encode("utf-8")
        else:
            payload_bytes = payload

        expected_msg = f"{timestamp}.".encode("utf-8") + payload_bytes
        computed_sig = hmac.new(secret.encode("utf-8"), expected_msg, hashlib.sha256).hexdigest()

        return hmac.compare_digest(computed_sig, v1_signature)
    except Exception:
        return False
