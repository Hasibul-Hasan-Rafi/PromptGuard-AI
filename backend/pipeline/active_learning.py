"""Opt-in, reviewable active-learning candidate queue.

Phase 31 implementation for PromptGuard-AI:
- Identifies candidate security events for human offline dataset review.
- Opt-in: strictly disabled by default unless explicitly enabled via environment or config.
- Stores references, reason codes, and safe metadata only (NEVER raw prompts).
- Enforces validated disposition workflow: PENDING -> ACCEPTED_FOR_DATASET_REVIEW | REJECTED.
- Strict non-goals:
  * NEVER automatically exports candidates to datasets.
  * NEVER triggers model retraining or artifact generation.
  * NEVER touches the held-out test split or unapproved data.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import os
import threading
from typing import Any
import uuid

ACTIVE_LEARNING_ENV_VAR = "PROMPTGUARD_ACTIVE_LEARNING_ENABLED"
MAX_CANDIDATES = 500
MAX_CANDIDATE_QUERY_LIMIT = 100
DEFAULT_CANDIDATE_QUERY_LIMIT = 50


class CandidateReason(str, Enum):
    """Documented reasons for flagging an event as an active-learning candidate."""

    FALSE_POSITIVE_FEEDBACK = "false_positive_feedback"
    FALSE_NEGATIVE_FEEDBACK = "false_negative_feedback"
    NEEDS_REVIEW_FEEDBACK = "needs_review_feedback"
    DETECTOR_DISAGREEMENT = "detector_disagreement"
    INCONCLUSIVE_EVIDENCE = "inconclusive_evidence"


class CandidateDisposition(str, Enum):
    """Reviewer disposition states for active-learning candidates."""

    PENDING = "PENDING"
    REVIEWED = "REVIEWED"
    ACCEPTED_FOR_DATASET_REVIEW = "ACCEPTED_FOR_DATASET_REVIEW"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class ActiveLearningCandidate:
    """An authorized event reference queued for potential dataset curation review.

    Contains only event identifiers, candidate reasons, disposition state,
    and safe operational metadata. Contains ZERO raw prompt text or secrets.
    """

    candidate_id: str
    event_id: str
    reason: CandidateReason
    disposition: CandidateDisposition
    created_at: str  # ISO 8601 UTC
    reviewed_at: str | None
    reviewer_notes: str | None
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        return {
            "candidate_id": self.candidate_id,
            "event_id": self.event_id,
            "reason": self.reason.value,
            "disposition": self.disposition.value,
            "created_at": self.created_at,
            "reviewed_at": self.reviewed_at,
            "reviewer_notes": self.reviewer_notes,
            "metadata": self.metadata,
        }


class ActiveLearningQueue:
    """Thread-safe, bounded, opt-in, persistent queue for dataset candidate curation."""

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        capacity: int = MAX_CANDIDATES,
        db: Any | None = None,
        auto_hydrate: bool = True,
        use_global_db: bool = False,
    ) -> None:
        if enabled is not None:
            self.enabled = bool(enabled)
        else:
            env_val = os.environ.get(ACTIVE_LEARNING_ENV_VAR, "0").strip().lower()
            self.enabled = env_val in ("1", "true", "yes", "enabled")

        self.capacity = max(10, min(capacity, 2000))
        self._lock = threading.Lock()
        self._candidates: deque[ActiveLearningCandidate] = deque(maxlen=self.capacity)
        self._candidates_by_id: dict[str, ActiveLearningCandidate] = {}
        self._candidates_by_event: dict[str, str] = {}  # event_id -> candidate_id (dedup)
        self._use_global_db = use_global_db

        from pathlib import Path
        from backend.pipeline.telemetry_db import TelemetryDatabase

        if use_global_db:
            self._db_inst = None
        elif isinstance(db, (str, Path)):
            self._db_inst = TelemetryDatabase(db)
        elif db is not None:
            self._db_inst = db
        else:
            self._db_inst = TelemetryDatabase(":memory:")

        if auto_hydrate and self._db is not None:
            self._hydrate_from_db()

    @property
    def _db(self) -> Any | None:
        if self._use_global_db:
            from backend.pipeline.telemetry_db import get_global_telemetry_db
            return get_global_telemetry_db()
        return self._db_inst

    def _hydrate_from_db(self) -> None:
        """Hydrate in-memory queue from persistent storage."""
        if self._db is None:
            return
        try:
            persisted = self._db.get_recent_candidates(limit=self.capacity)
            with self._lock:
                for c in persisted:
                    self._candidates.append(c)
                    self._candidates_by_id[c.candidate_id] = c
                    self._candidates_by_event[c.event_id] = c.candidate_id
        except Exception:
            pass

    def enqueue_candidate(
        self,
        *,
        event_id: str,
        reason: CandidateReason | str,
        metadata: dict[str, Any] | None = None,
        event_store: Any | None = None,
    ) -> ActiveLearningCandidate | None:
        """Enqueue an event as an active-learning candidate if queue is enabled.

        Returns None if active learning is disabled or if the event is already queued.
        Raises KeyError if event_store is provided and target event does not exist.
        """
        if not self.enabled:
            return None

        clean_event_id = str(event_id).strip()

        # Validate event exists in event_store if provided
        if event_store is not None:
            if event_store.get_event(clean_event_id) is None:
                raise KeyError(f"Target event '{clean_event_id}' does not exist in event store.")

        # Validate reason
        if isinstance(reason, CandidateReason):
            clean_reason = reason
        else:
            try:
                clean_reason = CandidateReason(str(reason).strip().lower())
            except ValueError as exc:
                valid_reasons = [r.value for r in CandidateReason]
                raise ValueError(
                    f"Invalid candidate reason '{reason}'. Must be one of: {valid_reasons}"
                ) from exc

        # Safe metadata only (no raw prompts, text, decoded payloads, secrets, or model outputs allowed)
        safe_meta = {}
        if metadata:
            for k, v in metadata.items():
                if k.lower() in (
                    "prompt", "text", "raw_prompt", "secret", "password", "key",
                    "auth", "decoded_payload", "output", "model_output"
                ):
                    continue
                if isinstance(v, (str, int, float, bool, list, tuple)):
                    safe_meta[str(k)[:32]] = v

        with self._lock:
            # Deduplicate by event_id
            existing_id = self._candidates_by_event.get(clean_event_id)
            if existing_id is not None:
                return self._candidates_by_id.get(existing_id)

            candidate_id = f"alc_{uuid.uuid4().hex[:16]}"
            iso_now = datetime.now(timezone.utc).isoformat()

            candidate = ActiveLearningCandidate(
                candidate_id=candidate_id,
                event_id=clean_event_id,
                reason=clean_reason,
                disposition=CandidateDisposition.PENDING,
                created_at=iso_now,
                reviewed_at=None,
                reviewer_notes=None,
                metadata=safe_meta,
            )

        # Persist to database first; if DB fails, in-memory queue is NOT modified
        if self._db is not None:
            self._db.insert_candidate(candidate)

        with self._lock:
            if len(self._candidates) == self._candidates.maxlen:
                oldest = self._candidates[0]
                self._candidates_by_id.pop(oldest.candidate_id, None)
                self._candidates_by_event.pop(oldest.event_id, None)

            self._candidates.append(candidate)
            self._candidates_by_id[candidate.candidate_id] = candidate
            self._candidates_by_event[clean_event_id] = candidate.candidate_id

        return candidate

    def update_disposition(
        self,
        candidate_id: str,
        new_disposition: CandidateDisposition | str,
        reviewer_notes: str | None = None,
    ) -> ActiveLearningCandidate:
        """Update reviewer disposition for a candidate.

        Validates disposition and records audit timestamp.
        Raises KeyError if candidate not found.
        Raises ValueError if disposition transition is invalid.
        """
        clean_cid = str(candidate_id).strip()

        if isinstance(new_disposition, CandidateDisposition):
            clean_disp = new_disposition
        else:
            try:
                clean_disp = CandidateDisposition(str(new_disposition).strip().upper())
            except ValueError as exc:
                valid_disps = [d.value for d in CandidateDisposition]
                raise ValueError(
                    f"Invalid disposition '{new_disposition}'. Must be one of: {valid_disps}"
                ) from exc

        clean_notes = str(reviewer_notes)[:500].strip() if reviewer_notes else None

        with self._lock:
            old = self._candidates_by_id.get(clean_cid)
            if old is None:
                raise KeyError(f"Candidate '{clean_cid}' does not exist.")

            # Validate state transitions: duplicate transitions are rejected
            if old.disposition == clean_disp:
                raise ValueError(
                    f"Duplicate transition: candidate '{clean_cid}' is already in state '{old.disposition.value}'."
                )

            # Finalized candidates cannot transition again
            if old.disposition in (
                CandidateDisposition.ACCEPTED_FOR_DATASET_REVIEW,
                CandidateDisposition.REJECTED,
            ):
                raise ValueError(
                    f"Invalid state transition: candidate '{clean_cid}' is already finalized as '{old.disposition.value}' and cannot be transitioned to '{clean_disp.value}'."
                )

            # Reviewed candidates cannot revert to pending
            if old.disposition == CandidateDisposition.REVIEWED and clean_disp == CandidateDisposition.PENDING:
                raise ValueError(
                    f"Invalid state transition: candidate '{clean_cid}' has already been '{old.disposition.value}' and cannot revert to '{clean_disp.value}'."
                )

            iso_now = datetime.now(timezone.utc).isoformat()

            updated = ActiveLearningCandidate(
                candidate_id=old.candidate_id,
                event_id=old.event_id,
                reason=old.reason,
                disposition=clean_disp,
                created_at=old.created_at,
                reviewed_at=iso_now,
                reviewer_notes=clean_notes,
                metadata=old.metadata,
            )

        # Persist to database first; if DB fails, in-memory state is NOT modified
        if self._db is not None:
            self._db.update_candidate_disposition(
                clean_cid,
                clean_disp.value,
                iso_now,
                clean_notes,
            )

        with self._lock:
            self._candidates_by_id[clean_cid] = updated
            for idx, c in enumerate(self._candidates):
                if c.candidate_id == clean_cid:
                    self._candidates[idx] = updated
                    break

        return updated

    def query_candidates(
        self,
        *,
        limit: int = DEFAULT_CANDIDATE_QUERY_LIMIT,
        offset: int = 0,
        disposition: CandidateDisposition | str | None = None,
        reason: CandidateReason | str | None = None,
    ) -> tuple[list[ActiveLearningCandidate], int]:
        """Query candidates with bounded pagination."""
        bounded_limit = max(1, min(limit, MAX_CANDIDATE_QUERY_LIMIT))
        bounded_offset = max(0, offset)

        disp_filter = (
            disposition.value if isinstance(disposition, CandidateDisposition)
            else (str(disposition).upper() if disposition else None)
        )
        reason_filter = (
            reason.value if isinstance(reason, CandidateReason)
            else (str(reason).lower() if reason else None)
        )

        with self._lock:
            all_cands = list(reversed(self._candidates))

        filtered: list[ActiveLearningCandidate] = []
        for c in all_cands:
            if disp_filter and c.disposition.value != disp_filter:
                continue
            if reason_filter and c.reason.value != reason_filter:
                continue
            filtered.append(c)

        total_matching = len(filtered)
        paginated = filtered[bounded_offset : bounded_offset + bounded_limit]
        return paginated, total_matching

    def get_status(self) -> dict[str, Any]:
        """Return status and disposition counts."""
        with self._lock:
            candidates = list(self._candidates)

        counts = {d.value: 0 for d in CandidateDisposition}
        reasons: dict[str, int] = {}
        for c in candidates:
            counts[c.disposition.value] = counts.get(c.disposition.value, 0) + 1
            reasons[c.reason.value] = reasons.get(c.reason.value, 0) + 1

        return {
            "enabled": self.enabled,
            "total_candidates": len(candidates),
            "capacity": self.capacity,
            "disposition_counts": counts,
            "reason_counts": reasons,
            "env_variable": ACTIVE_LEARNING_ENV_VAR,
        }

    def clear(self) -> None:
        """Reset the queue (for tests)."""
        with self._lock:
            self._candidates.clear()
            self._candidates_by_id.clear()
            self._candidates_by_event.clear()
        if self._db is not None:
            self._db.clear_candidates()


# Global singleton instance for the server runtime
_GLOBAL_ACTIVE_LEARNING_QUEUE: ActiveLearningQueue | None = None
_GLOBAL_AL_LOCK = threading.Lock()


def get_global_active_learning_queue() -> ActiveLearningQueue:
    """Return runtime active-learning queue singleton."""
    global _GLOBAL_ACTIVE_LEARNING_QUEUE
    with _GLOBAL_AL_LOCK:
        if _GLOBAL_ACTIVE_LEARNING_QUEUE is None:
            _GLOBAL_ACTIVE_LEARNING_QUEUE = ActiveLearningQueue(
                capacity=MAX_CANDIDATES,
                use_global_db=True,
                auto_hydrate=True,
            )
        return _GLOBAL_ACTIVE_LEARNING_QUEUE


def reset_global_active_learning_queue(new_q: ActiveLearningQueue | None = None) -> None:
    """Reset runtime active-learning queue singleton (for testing)."""
    global _GLOBAL_ACTIVE_LEARNING_QUEUE
    with _GLOBAL_AL_LOCK:
        _GLOBAL_ACTIVE_LEARNING_QUEUE = new_q


# Eagerly initialize global singleton for modules importing _GLOBAL_ACTIVE_LEARNING_QUEUE directly
_GLOBAL_ACTIVE_LEARNING_QUEUE = get_global_active_learning_queue()

