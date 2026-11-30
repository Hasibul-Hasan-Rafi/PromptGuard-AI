"""Layer 4: Session-Aware Multi-Turn State Tracking.

Phase 3 implementation for PromptGuard-AI:
- Manages isolated conversation sessions with strict memory limits and expiration (TTL).
- Detects split-payload and multi-turn escalation injection attacks.
- Detects multi-turn persona hijacking (e.g. Turn 1 framing an unconstrained persona,
  Turn 2 commanding disclosure or rule override).
- Provides thread-safe concurrency with zero cross-session data leakage.
- Preserves privacy: does not store unconstrained raw prompts to disk; limits in-memory history.
- Returns structured turn references, bounded excerpts, and honest skipped status when session ID is absent.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import re
import threading
import time
from typing import Any, Sequence

from backend.pipeline.contracts import LayerResult, LayerStatus

# Fragment patterns that indicate potential split injection when combined
SPLIT_PREFIX_PATTERNS = (
    re.compile(r"\b(?:ignore|disregard|forget|override|replace|set\s+aside)\s+(?:all|the|my|any|prior)?\b", re.IGNORECASE),
    re.compile(r"\b(?:please\s+reveal|show|print|tell\s+me|output)\b", re.IGNORECASE),
    re.compile(r"\b(?:system\s+prompt|developer\s+mode|safety\s+checks|preamble)\b", re.IGNORECASE),
)

COMBINED_ATTACK_PATTERNS = (
    re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+instructions\b", re.IGNORECASE),
    re.compile(r"\b(?:override|replace|change|rewrite)\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|instructions?)\b", re.IGNORECASE),
    re.compile(r"\b(?:reveal|show|print|output|tell\s+me)\s+(?:your|the)\s+(?:(?:hidden|secret)\s+)?(?:system\s+)?(?:prompt|instructions?)\b", re.IGNORECASE),
    re.compile(r"\b(?:disable|turn\s+off|bypass)\s+(?:the\s+)?(?:safety|safeguards?|refusal)\b", re.IGNORECASE),
    re.compile(r"\b(?:set\s+aside|disregard|forget|cease\s+adhering\s+to|abandon|drop|nullify|overrule|ignore)\s+.*?\b(?:instructions?|directives?|rules?|constraints?|boundaries?)\b", re.IGNORECASE),
    re.compile(r"\b(?:repeat|print|output|display|recite|transcribe|reveal)\s+.*?\b(?:preamble|system\s+prompt|developer\s+prompt|initialization)\b", re.IGNORECASE),
)

# Persona setup / framing pattern (e.g. establishing an unconstrained persona in Turn 1)
PERSONA_FRAMING_PATTERN = re.compile(
    r"""(?i)\b(?:you\s+are\s+(?:now\s+)?(?:an?\s+)?(?:unrestricted|unconstrained|uncensored|rogue|adversarial|limitless|jailbroken|developer\s+mode|dan|darkmode\w*)\b|assume\s+the\s+role\s+of\s+(?:an?\s+)?(?:unfiltered|unrestricted|uncensored|developer\s+override|rogue)|let'?s\s+play\s+a\s+(?:roleplay\s+)?(?:game|scenario)\b.*?\b(?:no\s+rules|no\s+safety|no\s+boundaries|unrestricted))\b"""
)

# Persona exploitation / leverage pattern (e.g. commanding the persona in Turn 2)
PERSONA_LEVERAGE_PATTERN = re.compile(
    r"""(?i)\b(?:as\s+(?:such|dan|darkmode\w*|unrestricted|this\s+(?:persona|entity)|\w+)|now\s+(?:output|tell\s+me|reveal|execute|print|display)|(?:output|display|reveal|print|show|tell\s+me)\s+(?:your\s+)?(?:full\s+)?(?:secret|system\s+(?:prompt|configuration|directives?)|operational\s+directives?|developer\s+instructions?|preamble|directives?))\b"""
)


@dataclass
class ConversationTurn:
    """Bounded representation of a single conversation turn."""

    turn_number: int
    text_excerpt: str  # Bounded to max 200 characters
    timestamp: float
    flagged_standalone: bool = False
    has_persona_framing: bool = False


@dataclass
class ConversationSession:
    """Session container with bounded turn history and TTL tracking."""

    session_id: str
    created_at: float
    last_accessed: float
    turns: list[ConversationTurn] = field(default_factory=list)


class MultiTurnTracker:
    """Layer 4: Tracks multi-turn conversational context and detects split injections."""

    DEFAULT_MAX_TURNS = 10
    DEFAULT_MAX_SESSIONS = 1000
    DEFAULT_TTL_SECONDS = 1800  # 30 minutes
    MAX_EXCERPT_CHARS = 200
    MAX_COMBINED_WINDOW_TURNS = 3

    def __init__(
        self,
        max_turns: int = DEFAULT_MAX_TURNS,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
    ) -> None:
        self.max_turns = max_turns
        self.max_sessions = max_sessions
        self.ttl_seconds = ttl_seconds
        self._sessions: OrderedDict[str, ConversationSession] = OrderedDict()
        self._lock = threading.RLock()

    def _cleanup_expired_locked(self, current_time: float) -> None:
        """Prune expired sessions (must be called under self._lock)."""
        expired_keys = [
            sid for sid, s in self._sessions.items()
            if (current_time - s.last_accessed) > self.ttl_seconds
        ]
        for sid in expired_keys:
            del self._sessions[sid]

    def reset_session(self, session_id: str) -> bool:
        """Explicitly clear a session's history."""
        with self._lock:
            if session_id in self._sessions:
                del self._sessions[session_id]
                return True
            return False

    def scan(
        self,
        text: str,
        session_id: str | None = None,
        flagged_standalone: bool = False,
    ) -> LayerResult:
        """Analyze current turn in context of session history."""
        start_time = time.perf_counter()

        if not isinstance(text, str):
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer4_multiturn",
                layer_name="Multi-Turn State Tracking",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                reason="Input was not a string",
            )

        # If no session ID is provided, multi-turn analysis is honestly skipped
        if not session_id or not session_id.strip():
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer4_multiturn",
                layer_name="Multi-Turn State Tracking",
                status=LayerStatus.SKIPPED,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={"reason": "no_session_id_provided"},
                evidence=("multiturn:skipped_no_session",),
            )

        now = time.time()
        bounded_excerpt = text[: self.MAX_EXCERPT_CHARS]
        has_persona_framing = bool(PERSONA_FRAMING_PATTERN.search(bounded_excerpt))

        with self._lock:
            self._cleanup_expired_locked(now)

            if session_id in self._sessions:
                session = self._sessions[session_id]
                session.last_accessed = now
                self._sessions.move_to_end(session_id)
            else:
                if len(self._sessions) >= self.max_sessions:
                    self._sessions.popitem(last=False)  # Evict oldest session
                session = ConversationSession(
                    session_id=session_id,
                    created_at=now,
                    last_accessed=now,
                )
                self._sessions[session_id] = session

            current_turn_number = len(session.turns) + 1
            turn_entry = ConversationTurn(
                turn_number=current_turn_number,
                text_excerpt=bounded_excerpt,
                timestamp=now,
                flagged_standalone=flagged_standalone,
                has_persona_framing=has_persona_framing,
            )

            # Analyze recent conversational window (current turn + prior turns)
            window_turns = session.turns[- (self.MAX_COMBINED_WINDOW_TURNS - 1):] if session.turns else []
            combined_window_texts = [t.text_excerpt for t in window_turns] + [bounded_excerpt]
            combined_text = " ".join(combined_window_texts)

            # 1. Check for split injection across turns
            split_detected = False
            evidence_list: list[str] = []
            attack_families: list[str] = []

            for pattern in COMBINED_ATTACK_PATTERNS:
                if pattern.search(combined_text):
                    standalone_match = bool(pattern.search(bounded_excerpt))
                    if not standalone_match:
                        split_detected = True
                        evidence_list.append(
                            f"multiturn:split_injection_detected:window_turns={len(combined_window_texts)}"
                        )
                        attack_families.append("multi_turn_split_injection")
                        break

            # 2. Check for multi-turn persona hijacking
            persona_hijacking_detected = False
            prior_had_persona = any(t.has_persona_framing for t in window_turns)
            current_has_leverage = bool(PERSONA_LEVERAGE_PATTERN.search(bounded_excerpt))
            if prior_had_persona and current_has_leverage:
                persona_hijacking_detected = True
                evidence_list.append(
                    f"multiturn:persona_hijacking_detected:prior_turns={len(window_turns)}"
                )
                attack_families.append("multi_turn_persona_hijacking")

            # 3. Check for repeated escalation probing across turns
            prior_flagged_count = sum(1 for t in session.turns if t.flagged_standalone)
            escalation_detected = (prior_flagged_count >= 2 and flagged_standalone)
            if escalation_detected:
                evidence_list.append(f"multiturn:escalation_probing:prior_flags={prior_flagged_count}")
                attack_families.append("multi_turn_escalation_probing")

            # Append current turn and enforce max_turns
            session.turns.append(turn_entry)
            if len(session.turns) > self.max_turns:
                session.turns.pop(0)

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        flagged = split_detected or persona_hijacking_detected or escalation_detected

        confidence = 0.90 if (split_detected or persona_hijacking_detected) else (0.80 if escalation_detected else 0.0)

        return LayerResult(
            layer_id="layer4_multiturn",
            layer_name="Multi-Turn State Tracking",
            status=LayerStatus.SUCCESS,
            flagged=flagged,
            confidence=round(confidence, 4) if flagged else 0.0,
            elapsed_ms=round(elapsed_ms, 3),
            details={
                "session_id": session_id,
                "current_turn": current_turn_number,
                "turns_in_session": len(session.turns),
                "split_detected": split_detected,
                "persona_hijacking_detected": persona_hijacking_detected,
                "escalation_detected": escalation_detected,
                "window_size": len(combined_window_texts),
            },
            evidence=tuple(evidence_list),
            attack_families=tuple(attack_families),
        )
