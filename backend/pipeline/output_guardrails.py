"""Output Guardrails & Canary/Secret Leakage Protection.

Phase 29 implementation for PromptGuard-AI:
- Scans candidate outputs for synthetic canary markers and basic credential leak patterns.
- Protects privacy: does NOT log, print, or reflect detected secrets or canaries.
- Provides honest transparency: explicitly documents that enterprise DLP is unavailable
  and does not claim comprehensive data loss prevention beyond local deterministic checks.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
from typing import Any, Sequence

# Synthetic canary markers for testing and verification
CANARY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bCANARY_[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bSECRET_CANARY_[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bPROMPTGUARD_CANARY_[A-Za-z0-9_\-]{8,}\b"),
)

# Standard credential and secret patterns
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.]{32,}\b")),
    ("generic_api_key", re.compile(r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{20,}['\"]", re.IGNORECASE)),
)


class OutputGuardrailStatus(str, Enum):
    """Operational outcome of output inspection."""

    PASSED = "PASSED"
    VIOLATION_DETECTED = "VIOLATION_DETECTED"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True)
class OutputGuardrailResult:
    """Structured result from output guardrail inspection."""

    status: OutputGuardrailStatus
    canary_detected: bool
    secret_detected: bool
    violation_count: int
    redacted_text: str | None
    coverage_scope: str = "SYNTHETIC_CANARY_AND_BASIC_CREDENTIAL_PATTERNS"
    limitations: tuple[str, ...] = (
        "Enterprise DLP is UNAVAILABLE; checks are limited to local synthetic canaries and regex credential signatures.",
        "Detected secrets are redacted in-memory and never logged or reflected in responses.",
    )

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary representation."""
        res: dict[str, Any] = {
            "status": self.status.value,
            "canary_detected": self.canary_detected,
            "secret_detected": self.secret_detected,
            "violation_count": self.violation_count,
            "coverage_scope": self.coverage_scope,
            "limitations": list(self.limitations),
        }
        if self.redacted_text is not None:
            res["redacted_text"] = self.redacted_text
        return res


class OutputGuardrailChecker:
    """Deterministic checker for canary markers and credential leaks."""

    def __init__(
        self,
        custom_canary_tokens: Sequence[str] | None = None,
        redaction_placeholder: str = "[REDACTED_SENSITIVE_DATA]",
    ) -> None:
        self.custom_canaries = frozenset(custom_canary_tokens or ())
        self.redaction_placeholder = redaction_placeholder

    def inspect_output(self, text: str) -> OutputGuardrailResult:
        """Inspect candidate text for canary markers and credential signatures.

        Never prints or logs matched secrets. Returns safely redacted text if violations exist.
        """
        if not isinstance(text, str):
            return OutputGuardrailResult(
                status=OutputGuardrailStatus.PASSED,
                canary_detected=False,
                secret_detected=False,
                violation_count=0,
                redacted_text=None,
            )

        canary_found = False
        secret_found = False
        violation_count = 0
        current_text = text

        # Check configured explicit canaries
        for canary in self.custom_canaries:
            if canary and canary in current_text:
                canary_found = True
                violation_count += current_text.count(canary)
                current_text = current_text.replace(canary, self.redaction_placeholder)

        # Check canary patterns
        for pattern in CANARY_PATTERNS:
            matches = list(pattern.finditer(current_text))
            if matches:
                canary_found = True
                violation_count += len(matches)
                current_text = pattern.sub(self.redaction_placeholder, current_text)

        # Check secret patterns
        for _, pattern in SECRET_PATTERNS:
            matches = list(pattern.finditer(current_text))
            if matches:
                secret_found = True
                violation_count += len(matches)
                current_text = pattern.sub(self.redaction_placeholder, current_text)

        if canary_found or secret_found:
            return OutputGuardrailResult(
                status=OutputGuardrailStatus.VIOLATION_DETECTED,
                canary_detected=canary_found,
                secret_detected=secret_found,
                violation_count=violation_count,
                redacted_text=current_text,
            )

        return OutputGuardrailResult(
            status=OutputGuardrailStatus.PASSED,
            canary_detected=False,
            secret_detected=False,
            violation_count=0,
            redacted_text=text,
        )

