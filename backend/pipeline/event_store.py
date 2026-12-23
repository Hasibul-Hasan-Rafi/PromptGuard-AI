"""Privacy-safe, bounded, local-only security event store.

Phase 31 implementation for PromptGuard-AI:
- Stores structured metadata about detection and defense events.
- Strictly bounds memory capacity and retrieval results.
- NEVER stores raw prompts, decoded content, secrets, full outputs, or API keys.
- Thread-safe under the server concurrency model.
- Provides real aggregated analytics for the SOC dashboard.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
import queue
import threading
from typing import Any
import uuid

from backend.pipeline.telemetry_db import TelemetryStorageError, _sanitize_string_value

MAX_STORED_EVENTS = 1000
MAX_QUERY_LIMIT = 100
DEFAULT_QUERY_LIMIT = 50


@dataclass(frozen=True)
class SecurityEvent:
    """Privacy-safe security event record.

    Contains only verified execution outcomes, rule identifiers, defense decisions,
    and measured latencies. Raw prompts, decoded tokens, and secrets are strictly excluded.
    """

    event_id: str
    timestamp: str  # ISO 8601 UTC
    request_id: str
    outcome: str  # "DETECTED" | "NO_KNOWN_PATTERN" | "ANALYSIS_ERROR" | "INVALID_INPUT"
    matched_rule_ids: tuple[str, ...]
    attack_category: str | None
    risk_level: str | None  # "critical" | "high" | "medium" | "low" | "benign"
    risk_score: float | None  # Strictly None unless continuously computed
    defense_action: str | None  # "BLOCK" | "SANITIZE_AND_FORWARD" | "MONITOR_ONLY" | "ALLOW"
    defense_status: str | None  # "ENFORCED" | "SIMULATED" | "NOT_APPLICABLE" | "FAILED"
    forwarding_status: str  # Strictly "NOT_FORWARDED" or "PROHIBITED_LOCAL_ONLY"
    latency_ms: float | None
    explanation_available: bool
    feedback_status: str  # "UNREVIEWED" | "TRUE_POSITIVE" | "FALSE_POSITIVE" | "FALSE_NEGATIVE" | "NEEDS_REVIEW"
    client_ip: str = "127.0.0.1"
    reason_code: str | None = None
    sanitization_method: str | None = None
    session_id: str | None = None
    canonical_threat_id: str | None = None
    attack_family: str | None = None
    contributing_layers: tuple[str, ...] = field(default_factory=tuple)
    processing_status: str = "PROCESSED"

    def to_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "request_id": self.request_id,
            "outcome": self.outcome,
            "matched_rule_ids": list(self.matched_rule_ids),
            "attack_category": self.attack_category,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "defense_action": self.defense_action,
            "defense_status": self.defense_status,
            "forwarding_status": self.forwarding_status,
            "latency_ms": round(self.latency_ms, 3) if self.latency_ms is not None else None,
            "explanation_available": self.explanation_available,
            "feedback_status": self.feedback_status,
            "client_ip": self.client_ip,
            "reason_code": self.reason_code,
            "sanitization_method": self.sanitization_method,
            "session_id": self.session_id,
            "canonical_threat_id": self.canonical_threat_id,
            "attack_family": self.attack_family or self.attack_category,
            "contributing_layers": list(self.contributing_layers),
            "processing_status": self.processing_status,
        }


class EventStore:
    """Thread-safe, bounded, persistent security event store."""

    def __init__(
        self,
        capacity: int = MAX_STORED_EVENTS,
        db: Any | None = None,
        *,
        auto_hydrate: bool = True,
        use_global_db: bool = False,
    ) -> None:
        self.capacity = max(10, min(capacity, 10000))
        self._lock = threading.Lock()
        self._events: deque[SecurityEvent] = deque(maxlen=self.capacity)
        self._events_by_id: dict[str, SecurityEvent] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._use_global_db = use_global_db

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
        """Hydrate in-memory ring buffer from persistent storage."""
        if self._db is None:
            return
        try:
            persisted = self._db.get_recent_events(limit=self.capacity)
            with self._lock:
                for ev in persisted:
                    self._events.append(ev)
                    self._events_by_id[ev.event_id] = ev
        except Exception:
            pass

    def record_event(
        self,
        *,
        outcome: str,
        matched_rule_ids: tuple[str, ...] | list[str] = (),
        attack_category: str | None = None,
        risk_level: str | None = None,
        risk_score: float | None = None,
        defense_action: str | None = None,
        defense_status: str | None = None,
        forwarding_status: str = "PROHIBITED_LOCAL_ONLY",
        latency_ms: float | None = None,
        explanation_available: bool = False,
        feedback_status: str = "UNREVIEWED",
        client_ip: str = "127.0.0.1",
        request_id: str | None = None,
        event_id: str | None = None,
        reason_code: str | None = None,
        sanitization_method: str | None = None,
        session_id: str | None = None,
        canonical_threat_id: str | None = None,
        attack_family: str | None = None,
        contributing_layers: tuple[str, ...] | list[str] = (),
        processing_status: str = "PROCESSED",
    ) -> SecurityEvent:
        """Record a validated, privacy-safe security event."""
        # Sanitize and validate inputs
        clean_outcome = str(outcome)[:32]
        clean_rules = tuple(str(r)[:32] for r in matched_rule_ids if r)
        clean_category = str(attack_category)[:64] if attack_category else None
        clean_risk_level = str(risk_level)[:32] if risk_level else None
        clean_action = str(defense_action)[:32] if defense_action else None
        clean_status = str(defense_status)[:32] if defense_status else None
        clean_forwarding = (
            "NOT_FORWARDED"
            if forwarding_status == "NOT_FORWARDED"
            else "PROHIBITED_LOCAL_ONLY"
        )
        clean_latency = max(0.0, float(latency_ms)) if latency_ms is not None else None
        clean_feedback = str(feedback_status)[:32]
        clean_ip = str(client_ip)[:45] if client_ip else "127.0.0.1"
        clean_reason = _sanitize_string_value(str(reason_code), max_len=64) if reason_code else None
        clean_san_method = _sanitize_string_value(str(sanitization_method), max_len=64) if sanitization_method else None
        clean_session = _sanitize_string_value(str(session_id), max_len=64).strip() if session_id else None
        clean_threat_id = _sanitize_string_value(str(canonical_threat_id), max_len=64).strip() if canonical_threat_id else None
        clean_family = _sanitize_string_value(str(attack_family or attack_category), max_len=64).strip() if (attack_family or attack_category) else None
        clean_layers = tuple(str(l)[:32] for l in contributing_layers if l)
        clean_proc_status = str(processing_status)[:32]

        new_event_id = event_id or f"evt_{uuid.uuid4().hex[:16]}"
        new_request_id = request_id or f"req_{uuid.uuid4().hex[:12]}"
        iso_timestamp = datetime.now(timezone.utc).isoformat()

        event = SecurityEvent(
            event_id=new_event_id,
            timestamp=iso_timestamp,
            request_id=new_request_id,
            outcome=clean_outcome,
            matched_rule_ids=clean_rules,
            attack_category=clean_category,
            risk_level=clean_risk_level,
            risk_score=risk_score,
            defense_action=clean_action,
            defense_status=clean_status,
            forwarding_status=clean_forwarding,
            latency_ms=clean_latency,
            explanation_available=bool(explanation_available),
            feedback_status=clean_feedback,
            client_ip=clean_ip,
            reason_code=clean_reason,
            sanitization_method=clean_san_method,
            session_id=clean_session,
            canonical_threat_id=clean_threat_id,
            attack_family=clean_family,
            contributing_layers=clean_layers,
            processing_status=clean_proc_status,
        )

        # Persist event metadata to database (fail-closed: do not silently fall back)
        if self._db is not None:
            self._db.insert_event(event)

        with self._lock:
            # If deque reaches maxlen, the oldest item is dropped automatically.
            # We must also clean up _events_by_id if the dropped item is discarded.
            if len(self._events) == self._events.maxlen:
                oldest = self._events[0]
                self._events_by_id.pop(oldest.event_id, None)

            self._events.append(event)
            self._events_by_id[event.event_id] = event
            subscribers_copy = list(self._subscribers)

        # Broadcast privacy-safe event payload to active SSE subscribers
        event_dict = event.to_dict()
        for sub_queue in subscribers_copy:
            try:
                sub_queue.put_nowait(event_dict)
            except Exception:
                pass

        # Deterministic event correlation
        try:
            from backend.pipeline.correlation import get_global_correlation_engine
            corr = get_global_correlation_engine()
            corr.correlate_event(event)
        except Exception:
            pass

        return event

    def subscribe(self, max_buffer: int = 100) -> queue.Queue[dict[str, Any]]:
        """Subscribe a bounded FIFO queue for real-time SSE stream delivery."""
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=max(10, min(max_buffer, 500)))
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        """Unsubscribe a FIFO queue from stream delivery."""
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def get_event(self, event_id: str) -> SecurityEvent | None:
        """Retrieve a single event by ID."""
        with self._lock:
            return self._events_by_id.get(str(event_id))

    def update_feedback_status(self, event_id: str, new_status: str) -> bool:
        """Update the feedback status of an existing event."""
        clean_status = str(new_status)[:32]
        with self._lock:
            old_event = self._events_by_id.get(str(event_id))
            if old_event is None:
                return False

            updated_event = SecurityEvent(
                event_id=old_event.event_id,
                timestamp=old_event.timestamp,
                request_id=old_event.request_id,
                outcome=old_event.outcome,
                matched_rule_ids=old_event.matched_rule_ids,
                attack_category=old_event.attack_category,
                risk_level=old_event.risk_level,
                risk_score=old_event.risk_score,
                defense_action=old_event.defense_action,
                defense_status=old_event.defense_status,
                forwarding_status=old_event.forwarding_status,
                latency_ms=old_event.latency_ms,
                explanation_available=old_event.explanation_available,
                feedback_status=clean_status,
                client_ip=old_event.client_ip,
                reason_code=old_event.reason_code,
                sanitization_method=old_event.sanitization_method,
            )

        # Update in database first; if DB fails, in-memory state is NOT modified
        if self._db is not None:
            self._db.update_event_feedback_status(event_id, clean_status)

        with self._lock:
            # Replace in map and list only after DB write succeeds
            self._events_by_id[event_id] = updated_event
            for idx, item in enumerate(self._events):
                if item.event_id == event_id:
                    self._events[idx] = updated_event
                    break

        return True

    def query_events(
        self,
        *,
        limit: int = DEFAULT_QUERY_LIMIT,
        offset: int = 0,
        outcome: str | None = None,
        defense_action: str | None = None,
        rule_id: str | None = None,
        feedback_status: str | None = None,
    ) -> tuple[list[SecurityEvent], int]:
        """Query events with filtering and bounded pagination."""
        bounded_limit = max(1, min(limit, MAX_QUERY_LIMIT))
        bounded_offset = max(0, offset)

        with self._lock:
            # Most recent first
            all_events = list(reversed(self._events))

        filtered: list[SecurityEvent] = []
        for ev in all_events:
            if outcome and ev.outcome.upper() != outcome.upper():
                continue
            if defense_action and (ev.defense_action or "").upper() != defense_action.upper():
                continue
            if rule_id and rule_id not in ev.matched_rule_ids:
                continue
            if feedback_status and ev.feedback_status.upper() != feedback_status.upper():
                continue
            filtered.append(ev)

        total_matching = len(filtered)
        paginated = filtered[bounded_offset : bounded_offset + bounded_limit]
        return paginated, total_matching

    def export_events(
        self,
        *,
        limit: int = 1000,
        outcome: str | None = None,
        defense_action: str | None = None,
        rule_id: str | None = None,
        feedback_status: str | None = None,
        attack_category: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
    ) -> tuple[list[dict[str, Any]], int, bool]:
        """Export security telemetry directly from authoritative SQLite store.

        Returns:
            (projected_records, total_matching, is_truncated)
        """
        db = self._db
        if db is None:
            raise TelemetryStorageError("Authoritative telemetry database is unavailable.")
        return db.export_events(
            limit=limit,
            outcome=outcome,
            defense_action=defense_action,
            rule_id=rule_id,
            feedback_status=feedback_status,
            attack_category=attack_category,
            start_time=start_time,
            end_time=end_time,
        )

    def get_overview_stats(self) -> dict[str, Any]:
        """Compute real, verified aggregated statistics across stored events."""
        with self._lock:
            events_snapshot = list(self._events)

        total_requests = len(events_snapshot)
        detections_count = 0
        defense_decisions_count = 0
        block_count = 0
        sanitization_count = 0
        monitor_count = 0
        allow_count = 0
        failure_count = 0
        status_distribution: dict[str, int] = {
            "ENFORCED": 0,
            "SIMULATED": 0,
            "FAILED": 0,
            "NOT_APPLICABLE": 0,
        }
        feedback_counts: dict[str, int] = {
            "UNREVIEWED": 0,
            "TRUE_POSITIVE": 0,
            "FALSE_POSITIVE": 0,
            "FALSE_NEGATIVE": 0,
            "NEEDS_REVIEW": 0,
        }
        rule_distribution: dict[str, int] = {}
        action_distribution: dict[str, int] = {}
        category_distribution: dict[str, int] = {}
        latencies: list[float] = []

        for ev in events_snapshot:
            # Detections
            if ev.outcome == "DETECTED":
                detections_count += 1

            # Defense
            if ev.defense_action:
                defense_decisions_count += 1
                action_distribution[ev.defense_action] = (
                    action_distribution.get(ev.defense_action, 0) + 1
                )
                if ev.defense_action == "BLOCK" and ev.defense_status == "ENFORCED":
                    block_count += 1
                elif ev.defense_action == "SANITIZE_AND_FORWARD":
                    sanitization_count += 1
                elif ev.defense_action == "MONITOR_ONLY":
                    monitor_count += 1
                elif ev.defense_action == "ALLOW":
                    allow_count += 1

            if ev.defense_status:
                status_distribution[ev.defense_status] = (
                    status_distribution.get(ev.defense_status, 0) + 1
                )
                if ev.defense_status == "FAILED":
                    failure_count += 1

            # Rules
            for r in ev.matched_rule_ids:
                rule_distribution[r] = rule_distribution.get(r, 0) + 1

            # Category
            if ev.attack_category:
                category_distribution[ev.attack_category] = (
                    category_distribution.get(ev.attack_category, 0) + 1
                )

            # Feedback
            fb_key = ev.feedback_status if ev.feedback_status in feedback_counts else "UNREVIEWED"
            feedback_counts[fb_key] = feedback_counts.get(fb_key, 0) + 1

            # Latency
            if ev.latency_ms is not None:
                latencies.append(ev.latency_ms)

        avg_latency_ms = (
            round(sum(latencies) / len(latencies), 3) if latencies else None
        )

        enforcement_rate = (
            round((status_distribution.get("ENFORCED", 0) / defense_decisions_count) * 100.0, 1)
            if defense_decisions_count > 0
            else None
        )

        return {
            "total_requests": total_requests,
            "detections_count": detections_count,
            "defense_decisions_count": defense_decisions_count,
            "confirmed_blocks_count": block_count,
            "confirmed_sanitizations_count": sanitization_count,
            "confirmed_monitors_count": monitor_count,
            "confirmed_allows_count": allow_count,
            "confirmed_failures_count": failure_count,
            "enforcement_rate": enforcement_rate,
            "status_distribution": status_distribution,
            "feedback_counts": feedback_counts,
            "rule_distribution": rule_distribution,
            "action_distribution": action_distribution,
            "category_distribution": category_distribution,
            "average_latency_ms": avg_latency_ms,
            "capacity": self.capacity,
            "is_empty": (total_requests == 0),
        }

    def get_activity_time_series(self, time_range: str = "24h") -> dict[str, Any]:
        """Compute bounded, privacy-safe time-bucketed activity metrics.

        Supported ranges:
        - "24h": 24 one-hour buckets
        - "7d": 7 one-day buckets
        - "30d": 30 one-day buckets
        - "custom": 14 one-day buckets
        """
        valid_ranges = {"24h", "7d", "30d", "custom"}
        normalized_range = (
            time_range.lower()
            if time_range and time_range.lower() in valid_ranges
            else "24h"
        )

        now = datetime.now(timezone.utc)

        if normalized_range == "24h":
            num_buckets = 24
            interval_str = "hour"
            step = timedelta(hours=1)
            curr_slot = now.replace(minute=0, second=0, microsecond=0)
            start_slot = curr_slot - timedelta(hours=num_buckets - 1)
            bucket_starts = [start_slot + timedelta(hours=i) for i in range(num_buckets)]
            labels = [b.strftime("%H:00") for b in bucket_starts]
            iso_keys = [b.isoformat() for b in bucket_starts]
        elif normalized_range == "7d":
            num_buckets = 7
            interval_str = "day"
            step = timedelta(days=1)
            curr_slot = now.replace(hour=0, minute=0, second=0, microsecond=0)
            start_slot = curr_slot - timedelta(days=num_buckets - 1)
            bucket_starts = [start_slot + timedelta(days=i) for i in range(num_buckets)]
            labels = [b.strftime("%b %d") for b in bucket_starts]
            iso_keys = [b.strftime("%Y-%m-%d") for b in bucket_starts]
        elif normalized_range == "custom":
            num_buckets = 14
            interval_str = "day"
            step = timedelta(days=1)
            curr_slot = now.replace(hour=0, minute=0, second=0, microsecond=0)
            start_slot = curr_slot - timedelta(days=num_buckets - 1)
            bucket_starts = [start_slot + timedelta(days=i) for i in range(num_buckets)]
            labels = [b.strftime("%b %d") for b in bucket_starts]
            iso_keys = [b.strftime("%Y-%m-%d") for b in bucket_starts]
        else:  # "30d"
            num_buckets = 30
            interval_str = "day"
            step = timedelta(days=1)
            curr_slot = now.replace(hour=0, minute=0, second=0, microsecond=0)
            start_slot = curr_slot - timedelta(days=num_buckets - 1)
            bucket_starts = [start_slot + timedelta(days=i) for i in range(num_buckets)]
            labels = [b.strftime("%b %d") for b in bucket_starts]
            iso_keys = [b.strftime("%Y-%m-%d") for b in bucket_starts]

        detected_counts = [0] * num_buckets
        benign_counts = [0] * num_buckets

        with self._lock:
            events_snapshot = list(self._events)

        window_start = bucket_starts[0]
        window_end = bucket_starts[-1] + step

        for ev in events_snapshot:
            try:
                ev_time = datetime.fromisoformat(ev.timestamp)
                if ev_time.tzinfo is None:
                    ev_time = ev_time.replace(tzinfo=timezone.utc)
            except Exception:
                continue

            if ev_time < window_start or ev_time >= window_end:
                continue

            offset_seconds = (ev_time - window_start).total_seconds()
            step_seconds = step.total_seconds()
            idx = int(offset_seconds // step_seconds)
            if 0 <= idx < num_buckets:
                if ev.outcome == "DETECTED":
                    detected_counts[idx] += 1
                else:
                    benign_counts[idx] += 1

        points = []
        for i in range(num_buckets):
            points.append({
                "timestamp": iso_keys[i],
                "label": labels[i],
                "detected": detected_counts[i],
                "benign": benign_counts[i],
                "total": detected_counts[i] + benign_counts[i],
            })

        total_detected = sum(detected_counts)
        total_benign = sum(benign_counts)

        return {
            "range": normalized_range,
            "interval": interval_str,
            "total_detected": total_detected,
            "total_benign": total_benign,
            "total_events": total_detected + total_benign,
            "points": points,
        }

    def clear(self) -> None:
        """Reset the event store (primarily for test isolation)."""
        with self._lock:
            self._events.clear()
            self._events_by_id.clear()
            self._subscribers.clear()
        if self._db is not None:
            self._db.clear_events()


# Global singleton instance for the server runtime
_GLOBAL_EVENT_STORE: EventStore | None = None
_GLOBAL_STORE_LOCK = threading.Lock()


def get_global_event_store() -> EventStore:
    """Return the runtime event store singleton."""
    global _GLOBAL_EVENT_STORE
    with _GLOBAL_STORE_LOCK:
        if _GLOBAL_EVENT_STORE is None:
            _GLOBAL_EVENT_STORE = EventStore(
                capacity=MAX_STORED_EVENTS,
                use_global_db=True,
                auto_hydrate=True,
            )
        return _GLOBAL_EVENT_STORE


def reset_global_event_store(new_store: EventStore | None = None) -> None:
    """Reset the runtime event store singleton (for testing)."""
    global _GLOBAL_EVENT_STORE
    with _GLOBAL_STORE_LOCK:
        _GLOBAL_EVENT_STORE = new_store


# Eagerly initialize global singleton for modules importing _GLOBAL_EVENT_STORE directly
_GLOBAL_EVENT_STORE = get_global_event_store()


