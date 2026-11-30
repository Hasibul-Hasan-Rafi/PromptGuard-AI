"""Controlled local feedback collection and audit mechanism.

Phase 31 implementation for PromptGuard-AI:
- Allows authorized reviewers to associate feedback labels with real security events.
- Rejects feedback for nonexistent events.
- Bounded capacity with concurrency safety.
- Strictly separates feedback from ground-truth labels and model training.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import threading
from typing import Any
import uuid

from backend.pipeline.event_store import EventStore, SecurityEvent

MAX_FEEDBACK_RECORDS = 1000
MAX_FEEDBACK_QUERY_LIMIT = 100
DEFAULT_FEEDBACK_QUERY_LIMIT = 50


class FeedbackLabel(str, Enum):
    """Permitted feedback labels for security events."""

    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    FALSE_NEGATIVE = "FALSE_NEGATIVE"
    NEEDS_REVIEW = "NEEDS_REVIEW"


@dataclass(frozen=True)
class FeedbackRecord:
    """Audit record of human reviewer feedback on a security event."""

    feedback_id: str
    event_id: str
    label: FeedbackLabel
    notes: str | None
    reviewer_id: str
    created_at: str  # ISO 8601 UTC

    def to_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        return {
            "feedback_id": self.feedback_id,
            "event_id": self.event_id,
            "label": self.label.value,
            "notes": self.notes,
            "reviewer_id": self.reviewer_id,
            "created_at": self.created_at,
        }


class FeedbackManager:
    """Thread-safe, bounded, persistent manager for reviewer feedback."""

    def __init__(
        self,
        capacity: int = MAX_FEEDBACK_RECORDS,
        db: Any | None = None,
        *,
        auto_hydrate: bool = True,
        use_global_db: bool = False,
    ) -> None:
        self.capacity = max(10, min(capacity, 5000))
        self._lock = threading.Lock()
        self._records: deque[FeedbackRecord] = deque(maxlen=self.capacity)
        self._records_by_id: dict[str, FeedbackRecord] = {}
        self._records_by_event: dict[str, list[FeedbackRecord]] = {}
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
        """Hydrate in-memory cache from persistent storage."""
        if self._db is None:
            return
        try:
            persisted = self._db.get_recent_feedback(limit=self.capacity)
            with self._lock:
                for r in persisted:
                    self._records.append(r)
                    self._records_by_id[r.feedback_id] = r
                    if r.event_id not in self._records_by_event:
                        self._records_by_event[r.event_id] = []
                    self._records_by_event[r.event_id].append(r)
        except Exception:
            pass

    def submit_feedback(
        self,
        *,
        event_id: str,
        label: FeedbackLabel | str,
        notes: str | None = None,
        reviewer_id: str | None = None,
        event_store: EventStore | None = None,
        active_learning_queue: Any | None = None,
    ) -> FeedbackRecord:
        """Submit feedback for a validated, existing security event.

        Raises:
            KeyError: If the target event does not exist in event_store.
            ValueError: If label is invalid.
        """
        clean_event_id = str(event_id).strip()

        # 1. Validate target event exists
        if event_store is not None:
            target_event = event_store.get_event(clean_event_id)
            if target_event is None:
                raise KeyError(f"Target event '{clean_event_id}' does not exist.")
        else:
            target_event = None

        # 2. Validate feedback label
        if isinstance(label, FeedbackLabel):
            clean_label = label
        else:
            try:
                clean_label = FeedbackLabel(str(label).strip().upper())
            except ValueError as exc:
                valid_labels = [l.value for l in FeedbackLabel]
                raise ValueError(
                    f"Invalid feedback label '{label}'. Must be one of: {valid_labels}"
                ) from exc

        # 3. Constrain strings
        clean_notes = str(notes)[:500].strip() if notes else None
        clean_reviewer = str(reviewer_id)[:64].strip() if reviewer_id else "local_analyst"

        feedback_id = f"fb_{uuid.uuid4().hex[:16]}"
        iso_timestamp = datetime.now(timezone.utc).isoformat()

        record = FeedbackRecord(
            feedback_id=feedback_id,
            event_id=clean_event_id,
            label=clean_label,
            notes=clean_notes,
            reviewer_id=clean_reviewer,
            created_at=iso_timestamp,
        )

        # Persist feedback record to database
        if self._db is not None:
            self._db.insert_feedback(record)

        with self._lock:
            if len(self._records) == self._records.maxlen:
                oldest = self._records[0]
                self._records_by_id.pop(oldest.feedback_id, None)
                if oldest.event_id in self._records_by_event:
                    self._records_by_event[oldest.event_id] = [
                        r for r in self._records_by_event[oldest.event_id]
                        if r.feedback_id != oldest.feedback_id
                    ]

            self._records.append(record)
            self._records_by_id[record.feedback_id] = record
            if clean_event_id not in self._records_by_event:
                self._records_by_event[clean_event_id] = []
            self._records_by_event[clean_event_id].append(record)

        # 4. Update status in event store
        if event_store is not None:
            event_store.update_feedback_status(clean_event_id, clean_label.value)

        # 5. Route to active learning queue if candidate reason applies
        if active_learning_queue is not None:
            try:
                from backend.pipeline.active_learning import CandidateReason

                reason_map = {
                    FeedbackLabel.FALSE_POSITIVE: CandidateReason.FALSE_POSITIVE_FEEDBACK,
                    FeedbackLabel.FALSE_NEGATIVE: CandidateReason.FALSE_NEGATIVE_FEEDBACK,
                    FeedbackLabel.NEEDS_REVIEW: CandidateReason.NEEDS_REVIEW_FEEDBACK,
                }
                if clean_label in reason_map:
                    candidate_reason = reason_map[clean_label]
                    metadata = {
                        "feedback_id": record.feedback_id,
                        "reviewer_id": record.reviewer_id,
                        "notes": record.notes,
                        "matched_rule_ids": list(target_event.matched_rule_ids) if target_event else [],
                        "defense_action": target_event.defense_action if target_event else None,
                    }
                    active_learning_queue.enqueue_candidate(
                        event_id=clean_event_id,
                        reason=candidate_reason,
                        metadata=metadata,
                        event_store=event_store,
                    )
            except Exception:
                # Active learning failure must never break feedback submission
                pass

        return record

    def get_feedback(self, feedback_id: str) -> FeedbackRecord | None:
        """Retrieve a feedback record by ID."""
        with self._lock:
            return self._records_by_id.get(str(feedback_id))

    def get_feedback_for_event(self, event_id: str) -> list[FeedbackRecord]:
        """Retrieve all feedback records associated with a specific event."""
        with self._lock:
            return list(self._records_by_event.get(str(event_id), []))

    def query_feedback(
        self,
        *,
        limit: int = DEFAULT_FEEDBACK_QUERY_LIMIT,
        offset: int = 0,
        event_id: str | None = None,
        label: FeedbackLabel | str | None = None,
    ) -> tuple[list[FeedbackRecord], int]:
        """Query feedback records with pagination."""
        bounded_limit = max(1, min(limit, MAX_FEEDBACK_QUERY_LIMIT))
        bounded_offset = max(0, offset)

        target_label = (
            label.value if isinstance(label, FeedbackLabel)
            else (str(label).upper() if label else None)
        )

        with self._lock:
            all_records = list(reversed(self._records))

        filtered: list[FeedbackRecord] = []
        for r in all_records:
            if event_id and r.event_id != event_id:
                continue
            if target_label and r.label.value != target_label:
                continue
            filtered.append(r)

        total_matching = len(filtered)
        paginated = filtered[bounded_offset : bounded_offset + bounded_limit]
        return paginated, total_matching

    def get_summary(self) -> dict[str, Any]:
        """Return counts by feedback label."""
        with self._lock:
            records = list(self._records)

        counts = {l.value: 0 for l in FeedbackLabel}
        for r in records:
            counts[r.label.value] = counts.get(r.label.value, 0) + 1

        return {
            "total_feedback": len(records),
            "label_counts": counts,
        }

    def clear(self) -> None:
        """Reset all feedback records (for testing)."""
        with self._lock:
            self._records.clear()
            self._records_by_id.clear()
            self._records_by_event.clear()
        if self._db is not None:
            self._db.clear_feedback()


# Global singleton instance for the server runtime
_GLOBAL_FEEDBACK_MANAGER: FeedbackManager | None = None
_GLOBAL_FEEDBACK_LOCK = threading.Lock()


def get_global_feedback_manager() -> FeedbackManager:
    """Return the runtime feedback manager singleton."""
    global _GLOBAL_FEEDBACK_MANAGER
    with _GLOBAL_FEEDBACK_LOCK:
        if _GLOBAL_FEEDBACK_MANAGER is None:
            _GLOBAL_FEEDBACK_MANAGER = FeedbackManager(
                capacity=MAX_FEEDBACK_RECORDS,
                use_global_db=True,
                auto_hydrate=True,
            )
        return _GLOBAL_FEEDBACK_MANAGER


def reset_global_feedback_manager(new_mgr: FeedbackManager | None = None) -> None:
    """Reset the runtime feedback manager singleton (for testing)."""
    global _GLOBAL_FEEDBACK_MANAGER
    with _GLOBAL_FEEDBACK_LOCK:
        _GLOBAL_FEEDBACK_MANAGER = new_mgr


# Eagerly initialize global singleton for modules importing _GLOBAL_FEEDBACK_MANAGER directly
_GLOBAL_FEEDBACK_MANAGER = get_global_feedback_manager()

