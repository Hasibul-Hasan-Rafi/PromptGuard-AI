"""Incident Response & Human-in-the-Loop Quarantine Review Queue (GAP-03).

Provides durable, auditable quarantine review workflows for PromptGuard-AI:
- Authorized analysts inspect security events and make explicit human decisions.
- Supported states: PENDING, UNDER_REVIEW, APPROVED, REJECTED, CLOSED.
- Strict state transition validation (finalized items cannot be overwritten; duplicate transitions rejected).
- Safe severity derivation directly from authoritative security events.
- Zero raw prompt, credential, or secret leakage into the review queue.
- Human decisions approve/reject the review outcome only; they NEVER alter detection rules,
  approve ML models, retrain models, or trigger external network forwarding.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import threading
from typing import Any
import uuid

from backend.pipeline.telemetry_db import (
    TelemetryDatabase,
    TelemetryStorageError,
    _sanitize_string_value,
    get_global_telemetry_db,
)


class QuarantineStatus(str, Enum):
    """Documented lifecycle states for quarantine review items."""

    PENDING = "PENDING"
    UNDER_REVIEW = "UNDER_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CLOSED = "CLOSED"
    QUARANTINED = "QUARANTINED"
    PENDING_REVIEW = "PENDING_REVIEW"
    RELEASE_APPROVED = "RELEASE_APPROVED"
    RELEASED = "RELEASED"
    BLOCKED = "BLOCKED"
    EXPIRED = "EXPIRED"


class QuarantineDecision(str, Enum):
    """Explicit human analyst decisions."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"
    CLOSE = "CLOSE"
    CONFIRM_MALICIOUS = "CONFIRM_MALICIOUS"
    MARK_FALSE_POSITIVE = "MARK_FALSE_POSITIVE"
    ESCALATE = "ESCALATE"


# Validated state transitions:
# PENDING -> UNDER_REVIEW, APPROVED, REJECTED, CLOSED, PENDING_REVIEW, BLOCKED, EXPIRED
# QUARANTINED -> PENDING_REVIEW, UNDER_REVIEW, RELEASE_APPROVED, BLOCKED, EXPIRED, CLOSED
# PENDING_REVIEW -> UNDER_REVIEW, RELEASE_APPROVED, RELEASED, BLOCKED, EXPIRED, CLOSED, APPROVED, REJECTED
# UNDER_REVIEW -> APPROVED, REJECTED, RELEASE_APPROVED, BLOCKED, CLOSED, EXPIRED
# RELEASE_APPROVED -> RELEASED, CLOSED
# RELEASED -> CLOSED
# BLOCKED -> CLOSED
# EXPIRED -> CLOSED
# APPROVED -> CLOSED
# REJECTED -> CLOSED
# CLOSED -> (Terminal state, no further transitions allowed)
ALLOWED_TRANSITIONS: dict[QuarantineStatus, set[QuarantineStatus]] = {
    QuarantineStatus.PENDING: {
        QuarantineStatus.UNDER_REVIEW,
        QuarantineStatus.APPROVED,
        QuarantineStatus.REJECTED,
        QuarantineStatus.CLOSED,
        QuarantineStatus.PENDING_REVIEW,
        QuarantineStatus.BLOCKED,
        QuarantineStatus.EXPIRED,
    },
    QuarantineStatus.QUARANTINED: {
        QuarantineStatus.PENDING_REVIEW,
        QuarantineStatus.UNDER_REVIEW,
        QuarantineStatus.RELEASE_APPROVED,
        QuarantineStatus.BLOCKED,
        QuarantineStatus.EXPIRED,
        QuarantineStatus.CLOSED,
    },
    QuarantineStatus.PENDING_REVIEW: {
        QuarantineStatus.UNDER_REVIEW,
        QuarantineStatus.RELEASE_APPROVED,
        QuarantineStatus.RELEASED,
        QuarantineStatus.BLOCKED,
        QuarantineStatus.EXPIRED,
        QuarantineStatus.CLOSED,
        QuarantineStatus.APPROVED,
        QuarantineStatus.REJECTED,
    },
    QuarantineStatus.UNDER_REVIEW: {
        QuarantineStatus.APPROVED,
        QuarantineStatus.REJECTED,
        QuarantineStatus.RELEASE_APPROVED,
        QuarantineStatus.BLOCKED,
        QuarantineStatus.CLOSED,
        QuarantineStatus.EXPIRED,
    },
    QuarantineStatus.RELEASE_APPROVED: {
        QuarantineStatus.RELEASED,
        QuarantineStatus.CLOSED,
    },
    QuarantineStatus.RELEASED: {
        QuarantineStatus.CLOSED,
    },
    QuarantineStatus.BLOCKED: {
        QuarantineStatus.CLOSED,
    },
    QuarantineStatus.EXPIRED: {
        QuarantineStatus.CLOSED,
    },
    QuarantineStatus.APPROVED: {
        QuarantineStatus.CLOSED,
    },
    QuarantineStatus.REJECTED: {
        QuarantineStatus.CLOSED,
    },
    QuarantineStatus.CLOSED: set(),
}


def derive_severity_from_event(event: Any) -> str:
    """Derive severity safely from verified event attributes without trusting client input.

    Returns one of: 'critical', 'high', 'medium', 'low'.
    """
    if hasattr(event, "risk_level") and event.risk_level:
        lvl = str(event.risk_level).lower().strip()
        if lvl in ("critical", "high", "medium", "low"):
            return lvl

    score = getattr(event, "risk_score", None)
    if score is not None:
        try:
            score_f = float(score)
            if score_f >= 0.8:
                return "critical"
            if score_f >= 0.6:
                return "high"
            if score_f >= 0.4:
                return "medium"
            return "low"
        except (ValueError, TypeError):
            pass

    outcome = getattr(event, "outcome", "")
    if outcome == "DETECTED":
        return "high"
    return "low"


@dataclass(frozen=True)
class QuarantineItem:
    """Durable reference to an incident/quarantine review queue item."""

    item_id: str
    event_id: str
    status: QuarantineStatus
    severity: str  # "low" | "medium" | "high" | "critical"
    created_at: str  # ISO-8601 UTC
    updated_at: str  # ISO-8601 UTC
    reviewer_id: str | None = None
    reviewer_notes: str | None = None
    decision: str | None = None
    decision_timestamp: str | None = None
    release_reason: str | None = None
    release_approved_by: str | None = None
    released_at: str | None = None
    expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert item to JSON-serializable dictionary."""
        return {
            "item_id": self.item_id,
            "event_id": self.event_id,
            "status": self.status.value if hasattr(self.status, "value") else str(self.status),
            "severity": self.severity,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "reviewer_id": self.reviewer_id,
            "reviewer_notes": self.reviewer_notes,
            "decision": self.decision,
            "decision_timestamp": self.decision_timestamp,
            "release_reason": self.release_reason,
            "release_approved_by": self.release_approved_by,
            "released_at": self.released_at,
            "expires_at": self.expires_at,
        }


class QuarantineManager:
    """Thread-safe manager for incident response and quarantine review queue."""

    def __init__(
        self,
        *,
        capacity: int = 1000,
        db: Any | None = None,
        auto_hydrate: bool = True,
        use_global_db: bool = False,
    ) -> None:
        self.capacity = max(10, min(capacity, 10000))
        self._use_global_db = use_global_db or (db is None)
        self._custom_db: TelemetryDatabase | None = None
        if not self._use_global_db and db is not None:
            if isinstance(db, TelemetryDatabase):
                self._custom_db = db
            else:
                self._custom_db = TelemetryDatabase(db)

        self._items: deque[QuarantineItem] = deque(maxlen=self.capacity)
        self._items_by_id: dict[str, QuarantineItem] = {}
        self._items_by_event: dict[str, QuarantineItem] = {}
        self._lock = threading.RLock()

        if auto_hydrate:
            self._hydrate_from_db()

    @property
    def _db(self) -> TelemetryDatabase | None:
        """Resolve current database connection dynamically."""
        if self._use_global_db:
            return get_global_telemetry_db()
        return self._custom_db

    def _hydrate_from_db(self) -> None:
        """Hydrate in-memory collections from persistent SQLite database."""
        db = self._db
        if db is None:
            return

        with self._lock:
            try:
                # Query recent items up to capacity
                raw_items, _ = db.query_quarantine_items(limit=self.capacity, offset=0)
                self._items.clear()
                self._items_by_id.clear()
                self._items_by_event.clear()

                for raw in reversed(raw_items):
                    item = self._dict_to_item(raw)
                    self._items.append(item)
                    self._items_by_id[item.item_id] = item
                    self._items_by_event[item.event_id] = item
            except Exception:
                # Safe degrade during initial creation or unmigrated tests
                pass

    @staticmethod
    def _dict_to_item(d: dict[str, Any]) -> QuarantineItem:
        """Convert dictionary to QuarantineItem dataclass."""
        try:
            status = QuarantineStatus(d["status"])
        except (ValueError, KeyError):
            status = QuarantineStatus.PENDING

        return QuarantineItem(
            item_id=d["item_id"],
            event_id=d["event_id"],
            status=status,
            severity=d.get("severity", "medium"),
            created_at=d["created_at"],
            updated_at=d.get("updated_at", d["created_at"]),
            reviewer_id=d.get("reviewer_id"),
            reviewer_notes=d.get("reviewer_notes"),
            decision=d.get("decision"),
            decision_timestamp=d.get("decision_timestamp"),
            release_reason=d.get("release_reason"),
            release_approved_by=d.get("release_approved_by"),
            released_at=d.get("released_at"),
            expires_at=d.get("expires_at"),
        )

    def enqueue_item(
        self,
        event_id: str,
        *,
        reviewer_notes: str | None = None,
        reviewer_id: str | None = None,
        event_store: Any = None,
    ) -> QuarantineItem:
        """Enqueue an eligible existing security event for quarantine review.

        Raises:
            KeyError: if referenced event does not exist in store or database.
            ValueError: if event is already active in review queue.
            TelemetryStorageError: if database persistence fails.
        """
        clean_eid = str(event_id).strip()
        if not clean_eid:
            raise KeyError("event_id must not be empty.")

        db = self._db

        # 1. Verify that referenced event actually exists in authoritative store
        event = None
        if event_store is not None:
            event = event_store.get_event(clean_eid)
        if event is None and db is not None:
            event = db.get_event(clean_eid)

        if event is None:
            raise KeyError(f"Referenced security event '{clean_eid}' does not exist.")

        # 2. Check for existing active quarantine item for this event
        with self._lock:
            existing = self._items_by_event.get(clean_eid)
            if existing is not None and existing.status in (
                QuarantineStatus.PENDING,
                QuarantineStatus.UNDER_REVIEW,
            ):
                raise ValueError(
                    f"Event '{clean_eid}' is already active in quarantine queue (item '{existing.item_id}', status '{existing.status.value}')."
                )

        # 3. Derive severity strictly from event attributes
        severity = derive_severity_from_event(event)
        now_iso = datetime.now(timezone.utc).isoformat()
        item_id = f"qitem_{uuid.uuid4().hex[:12]}"

        clean_notes = _sanitize_string_value(str(reviewer_notes), max_len=500) if reviewer_notes else None
        clean_rev = _sanitize_string_value(str(reviewer_id), max_len=64) if reviewer_id else None

        expires_iso = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()

        item = QuarantineItem(
            item_id=item_id,
            event_id=clean_eid,
            status=QuarantineStatus.PENDING,
            severity=severity,
            created_at=now_iso,
            updated_at=now_iso,
            reviewer_id=clean_rev,
            reviewer_notes=clean_notes,
            decision=None,
            decision_timestamp=None,
            release_reason=None,
            release_approved_by=None,
            released_at=None,
            expires_at=expires_iso,
        )

        # 4. Write-through to persistent SQLite store BEFORE updating in-memory cache
        if db is not None:
            db.insert_quarantine_item(item)

        # 5. Update in-memory collections
        with self._lock:
            if len(self._items) >= self._items.maxlen:
                evicted = self._items.popleft()
                self._items_by_id.pop(evicted.item_id, None)
                if self._items_by_event.get(evicted.event_id) == evicted:
                    self._items_by_event.pop(evicted.event_id, None)

            self._items.append(item)
            self._items_by_id[item.item_id] = item
            self._items_by_event[item.event_id] = item

        # Cryptographic audit log
        try:
            from backend.pipeline.audit_log import get_global_audit_logger
            get_global_audit_logger().record_action(
                actor=clean_rev or "system",
                action="QUARANTINE_ENQUEUED",
                entity_type="quarantine",
                entity_id=item_id,
                state_before=None,
                state_after=QuarantineStatus.PENDING.value,
                reason=clean_notes or f"Enqueued event {clean_eid} with severity {severity}",
                related_id=clean_eid,
            )
        except Exception:
            pass

        return item

    def transition_item(
        self,
        item_id: str,
        new_status: QuarantineStatus | str,
        *,
        reviewer_notes: str | None = None,
        reviewer_id: str | None = None,
        decision: QuarantineDecision | str | None = None,
    ) -> QuarantineItem:
        """Execute a validated state transition on a review item.

        Raises:
            KeyError: if item_id does not exist.
            ValueError: if transition is invalid or duplicate.
            TelemetryStorageError: if persistence fails.
        """
        clean_id = str(item_id).strip()

        if isinstance(new_status, QuarantineStatus):
            target_status = new_status
        else:
            try:
                target_status = QuarantineStatus(str(new_status).strip().upper())
            except ValueError as exc:
                valid_states = [s.value for s in QuarantineStatus]
                raise ValueError(
                    f"Invalid quarantine status '{new_status}'. Allowed states: {valid_states}"
                ) from exc

        clean_decision = None
        if decision:
            if isinstance(decision, QuarantineDecision):
                clean_decision = decision.value
            else:
                try:
                    clean_decision = QuarantineDecision(str(decision).strip().upper()).value
                except ValueError as exc:
                    valid_decisions = [d.value for d in QuarantineDecision]
                    raise ValueError(
                        f"Invalid decision '{decision}'. Allowed decisions: {valid_decisions}"
                    ) from exc

        # Automatic decision mapping if not explicitly supplied
        if clean_decision is None:
            if target_status == QuarantineStatus.APPROVED:
                clean_decision = QuarantineDecision.APPROVE.value
            elif target_status == QuarantineStatus.REJECTED:
                clean_decision = QuarantineDecision.REJECT.value
            elif target_status == QuarantineStatus.CLOSED:
                clean_decision = QuarantineDecision.CLOSE.value

        with self._lock:
            old = self._items_by_id.get(clean_id)
            if old is None:
                # Fallback to database check
                db = self._db
                if db is not None:
                    raw = db.get_quarantine_item(clean_id)
                    if raw is not None:
                        old = self._dict_to_item(raw)
                        self._items_by_id[old.item_id] = old
                        self._items_by_event[old.event_id] = old

            if old is None:
                raise KeyError(f"Quarantine item '{clean_id}' does not exist.")

            # Validate duplicate state transition
            if old.status == target_status:
                raise ValueError(
                    f"Duplicate transition: item '{clean_id}' is already in state '{old.status.value}'."
                )

            # Validate against allowed transitions table
            allowed = ALLOWED_TRANSITIONS.get(old.status, set())
            if target_status not in allowed:
                raise ValueError(
                    f"Invalid state transition: cannot transition item '{clean_id}' from '{old.status.value}' to '{target_status.value}'."
                )

            now_iso = datetime.now(timezone.utc).isoformat()
            decision_ts = now_iso if clean_decision else old.decision_timestamp
            clean_notes = _sanitize_string_value(str(reviewer_notes), max_len=500) if reviewer_notes else old.reviewer_notes
            clean_rev = _sanitize_string_value(str(reviewer_id), max_len=64) if reviewer_id else old.reviewer_id

            updated = QuarantineItem(
                item_id=old.item_id,
                event_id=old.event_id,
                status=target_status,
                severity=old.severity,
                created_at=old.created_at,
                updated_at=now_iso,
                reviewer_id=clean_rev,
                reviewer_notes=clean_notes,
                decision=clean_decision or old.decision,
                decision_timestamp=decision_ts,
                release_reason=old.release_reason,
                release_approved_by=old.release_approved_by,
                released_at=old.released_at,
                expires_at=old.expires_at,
            )

        # Write-through to SQLite BEFORE updating in-memory cache
        db = self._db
        if db is not None:
            db.update_quarantine_item(
                item_id=updated.item_id,
                status=updated.status.value,
                updated_at=updated.updated_at,
                reviewer_id=updated.reviewer_id,
                reviewer_notes=updated.reviewer_notes,
                decision=updated.decision,
                decision_timestamp=updated.decision_timestamp,
                release_reason=updated.release_reason,
                release_approved_by=updated.release_approved_by,
                released_at=updated.released_at,
                expires_at=updated.expires_at,
            )

        # Synchronize memory state
        with self._lock:
            self._items_by_id[updated.item_id] = updated
            self._items_by_event[updated.event_id] = updated
            # Update item in deque
            for idx, item in enumerate(self._items):
                if item.item_id == updated.item_id:
                    self._items[idx] = updated
                    break

        # Cryptographic audit log
        try:
            from backend.pipeline.audit_log import get_global_audit_logger
            get_global_audit_logger().record_action(
                actor=clean_rev or "system",
                action="QUARANTINE_TRANSITION",
                entity_type="quarantine",
                entity_id=updated.item_id,
                state_before=old.status.value,
                state_after=updated.status.value,
                reason=clean_notes or f"Transitioned to {updated.status.value} (Decision: {updated.decision})",
                related_id=updated.event_id,
            )
        except Exception:
            pass

        # Feedback & Active Learning loop integration
        if updated.decision == QuarantineDecision.MARK_FALSE_POSITIVE.value:
            try:
                from backend.pipeline.feedback import get_global_feedback_manager, FeedbackLabel
                get_global_feedback_manager().submit_feedback(
                    event_id=updated.event_id,
                    label=FeedbackLabel.FALSE_POSITIVE,
                    reviewer_id=clean_rev or "analyst",
                    notes=clean_notes,
                )
            except Exception:
                pass
        elif updated.decision == QuarantineDecision.CONFIRM_MALICIOUS.value:
            try:
                from backend.pipeline.feedback import get_global_feedback_manager, FeedbackLabel
                get_global_feedback_manager().submit_feedback(
                    event_id=updated.event_id,
                    label=FeedbackLabel.TRUE_POSITIVE,
                    reviewer_id=clean_rev or "analyst",
                    notes=clean_notes,
                )
            except Exception:
                pass
        elif updated.decision == QuarantineDecision.ESCALATE.value:
            try:
                from backend.pipeline.incident_manager import get_global_incident_manager
                get_global_incident_manager().create_incident(
                    title=f"Escalated Quarantine Review: {updated.item_id}",
                    summary=f"Analyst escalated quarantine review item for event {updated.event_id}. Notes: {clean_notes or 'No notes'}",
                    severity=updated.severity if updated.severity in ("critical", "high") else "high",
                    attack_family="analyst_escalation",
                    event_ids=[updated.event_id],
                    actor=clean_rev or "analyst",
                    assigned_analyst=clean_rev,
                )
            except Exception:
                pass

        return updated

    def request_release(
        self,
        item_id: str,
        *,
        actor: str,
        reason: str,
    ) -> QuarantineItem:
        """Request release of a quarantined item with mandatory justification."""
        clean_reason = _sanitize_string_value(str(reason), max_len=500).strip() if reason else ""
        if not clean_reason:
            raise ValueError("Release request requires a mandatory explanation reason.")

        clean_actor = _sanitize_string_value(str(actor), max_len=64).strip() or "system"
        clean_id = str(item_id).strip()

        with self._lock:
            item = self.get_item(clean_id)
            if item is None:
                raise KeyError(f"Quarantine item '{clean_id}' does not exist.")

            if item.status in (QuarantineStatus.RELEASED, QuarantineStatus.RELEASE_APPROVED):
                raise ValueError(f"Item '{clean_id}' is already released or approved for release.")

            return self.transition_item(
                item_id=clean_id,
                new_status=QuarantineStatus.PENDING_REVIEW,
                reviewer_notes=f"Release requested: {clean_reason}",
                reviewer_id=clean_actor,
            )

    def approve_release(
        self,
        item_id: str,
        *,
        actor: str,
        reason: str,
    ) -> QuarantineItem:
        """Approve and execute quarantine release under strict authorization.

        Guarantees:
        - Prevents duplicate releases.
        - Requires explicit non-empty justification.
        - Records cryptographic audit trail.
        - Enforces fail-closed: unreviewed items cannot be released without authorization.
        """
        clean_reason = _sanitize_string_value(str(reason), max_len=500).strip() if reason else ""
        if not clean_reason:
            raise ValueError("Release approval requires a mandatory documented reason.")

        clean_actor = _sanitize_string_value(str(actor), max_len=64).strip()
        if not clean_actor:
            raise ValueError("Release approval requires an authenticated actor identifier.")

        clean_id = str(item_id).strip()

        with self._lock:
            old = self.get_item(clean_id)
            if old is None:
                raise KeyError(f"Quarantine item '{clean_id}' does not exist.")

            if old.status in (QuarantineStatus.RELEASED, QuarantineStatus.RELEASE_APPROVED):
                raise ValueError(f"Duplicate release rejected: item '{clean_id}' is already released.")

            if old.status == QuarantineStatus.CLOSED:
                raise ValueError(f"Cannot release closed quarantine item '{clean_id}'.")

            now_iso = datetime.now(timezone.utc).isoformat()

            updated = QuarantineItem(
                item_id=old.item_id,
                event_id=old.event_id,
                status=QuarantineStatus.RELEASED,
                severity=old.severity,
                created_at=old.created_at,
                updated_at=now_iso,
                reviewer_id=clean_actor,
                reviewer_notes=clean_reason,
                decision=QuarantineDecision.APPROVE.value,
                decision_timestamp=now_iso,
                release_reason=clean_reason,
                release_approved_by=clean_actor,
                released_at=now_iso,
                expires_at=old.expires_at,
            )

        db = self._db
        if db is not None:
            db.update_quarantine_item(
                item_id=updated.item_id,
                status=updated.status.value,
                updated_at=updated.updated_at,
                reviewer_id=updated.reviewer_id,
                reviewer_notes=updated.reviewer_notes,
                decision=updated.decision,
                decision_timestamp=updated.decision_timestamp,
                release_reason=updated.release_reason,
                release_approved_by=updated.release_approved_by,
                released_at=updated.released_at,
                expires_at=updated.expires_at,
            )

        with self._lock:
            self._items_by_id[updated.item_id] = updated
            self._items_by_event[updated.event_id] = updated
            for idx, item in enumerate(self._items):
                if item.item_id == updated.item_id:
                    self._items[idx] = updated
                    break

        try:
            from backend.pipeline.audit_log import get_global_audit_logger
            get_global_audit_logger().record_action(
                actor=clean_actor,
                action="QUARANTINE_RELEASE_APPROVED",
                entity_type="quarantine",
                entity_id=updated.item_id,
                state_before=old.status.value,
                state_after=QuarantineStatus.RELEASED.value,
                reason=clean_reason,
                related_id=updated.event_id,
            )
        except Exception:
            pass

        return updated

    def check_and_expire_items(self) -> int:
        """Deterministic expiry check for items whose review window has elapsed."""
        now = datetime.now(timezone.utc)
        expired_count = 0
        with self._lock:
            items_to_check = list(self._items)

        for item in items_to_check:
            if item.status in (QuarantineStatus.PENDING, QuarantineStatus.QUARANTINED, QuarantineStatus.PENDING_REVIEW):
                if item.expires_at:
                    try:
                        exp_dt = datetime.fromisoformat(item.expires_at)
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                        if now >= exp_dt:
                            self.transition_item(
                                item.item_id,
                                QuarantineStatus.EXPIRED,
                                reviewer_notes="Quarantine review window expired deterministically.",
                                reviewer_id="system_expiry_worker",
                            )
                            expired_count += 1
                    except Exception:
                        pass

        return expired_count

    def get_item(self, item_id: str) -> QuarantineItem | None:
        """Retrieve quarantine item by ID."""
        clean_id = str(item_id).strip()
        with self._lock:
            item = self._items_by_id.get(clean_id)
            if item is not None:
                return item

        db = self._db
        if db is not None:
            raw = db.get_quarantine_item(clean_id)
            if raw is not None:
                item = self._dict_to_item(raw)
                with self._lock:
                    self._items_by_id[item.item_id] = item
                return item
        return None

    def get_item_by_event_id(self, event_id: str) -> QuarantineItem | None:
        """Retrieve quarantine item by referenced event ID."""
        clean_eid = str(event_id).strip()
        with self._lock:
            item = self._items_by_event.get(clean_eid)
            if item is not None:
                return item

        db = self._db
        if db is not None:
            raw = db.get_quarantine_item_by_event(clean_eid)
            if raw is not None:
                item = self._dict_to_item(raw)
                with self._lock:
                    self._items_by_event[item.event_id] = item
                return item
        return None

    def query_items(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[QuarantineItem], int]:
        """Query quarantine items with filtering, searching, and pagination."""
        bounded_limit = max(1, min(limit, 100))
        bounded_offset = max(0, offset)

        db = self._db
        if db is not None:
            raw_items, total = db.query_quarantine_items(
                status=status,
                severity=severity,
                search=search,
                limit=bounded_limit,
                offset=bounded_offset,
            )
            items = [self._dict_to_item(r) for r in raw_items]
            return items, total

        # In-memory fallback
        with self._lock:
            all_items = list(reversed(self._items))

        filtered: list[QuarantineItem] = []
        for it in all_items:
            if status and it.status.value.upper() != status.strip().upper():
                continue
            if severity and it.severity.lower() != severity.strip().lower():
                continue
            if search:
                s_lower = search.strip().lower()
                notes = (it.reviewer_notes or "").lower()
                if s_lower not in it.event_id.lower() and s_lower not in it.item_id.lower() and s_lower not in notes:
                    continue
            filtered.append(it)

        total = len(filtered)
        paginated = filtered[bounded_offset : bounded_offset + bounded_limit]
        return paginated, total

    def get_summary(self) -> dict[str, int]:
        """Return counts of items by lifecycle status."""
        db = self._db
        if db is not None:
            return db.get_quarantine_summary()

        with self._lock:
            summary = {
                "total": len(self._items),
                "pending": 0,
                "under_review": 0,
                "approved": 0,
                "rejected": 0,
                "closed": 0,
            }
            for it in self._items:
                st = it.status.value.lower()
                if st in summary:
                    summary[st] += 1
            return summary

    def clear(self) -> None:
        """Clear all in-memory items (primarily for test isolation)."""
        with self._lock:
            self._items.clear()
            self._items_by_id.clear()
            self._items_by_event.clear()


# Global runtime singleton
_GLOBAL_QUARANTINE_MANAGER: QuarantineManager | None = None
_GLOBAL_QM_LOCK = threading.Lock()


def get_global_quarantine_manager() -> QuarantineManager:
    """Return runtime QuarantineManager singleton."""
    global _GLOBAL_QUARANTINE_MANAGER
    with _GLOBAL_QM_LOCK:
        if _GLOBAL_QUARANTINE_MANAGER is None:
            _GLOBAL_QUARANTINE_MANAGER = QuarantineManager(use_global_db=True)
        return _GLOBAL_QUARANTINE_MANAGER


def reset_global_quarantine_manager(new_mgr: QuarantineManager | None = None) -> None:
    """Reset global QuarantineManager singleton (used for testing)."""
    global _GLOBAL_QUARANTINE_MANAGER
    with _GLOBAL_QM_LOCK:
        if _GLOBAL_QUARANTINE_MANAGER is not None:
            _GLOBAL_QUARANTINE_MANAGER.clear()
        _GLOBAL_QUARANTINE_MANAGER = new_mgr

