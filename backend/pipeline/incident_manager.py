"""Incident Response & Security Incident Lifecycle Manager.

Phase 5 Implementation:
- Structured incident lifecycle: NEW, TRIAGED, INVESTIGATING, CONTAINED, RESOLVED, CLOSED, REOPENED.
- Strict transition validation preventing invalid or skipping status movements.
- Mandatory justification for reopening closed incidents or resolving active incidents.
- Comprehensive status history tracking and integration with append-only cryptographic audit logging.
- Multi-event aggregation across sessions and correlated attack vectors.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
import threading
from typing import Any
import uuid

from backend.pipeline.audit_log import AuditLogger, get_global_audit_logger
from backend.pipeline.telemetry_db import (
    TelemetryDatabase,
    TelemetryStorageError,
    _sanitize_string_value,
    get_global_telemetry_db,
)


class IncidentStatus(str, Enum):
    """Documented lifecycle states for security incidents."""

    NEW = "NEW"
    TRIAGED = "TRIAGED"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    REOPENED = "REOPENED"


# Validated state transitions graph
ALLOWED_INCIDENT_TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    IncidentStatus.NEW: {
        IncidentStatus.TRIAGED,
        IncidentStatus.INVESTIGATING,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.TRIAGED: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.CONTAINED,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.INVESTIGATING: {
        IncidentStatus.CONTAINED,
        IncidentStatus.RESOLVED,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.CONTAINED: {
        IncidentStatus.RESOLVED,
        IncidentStatus.INVESTIGATING,
        IncidentStatus.CLOSED,
    },
    IncidentStatus.RESOLVED: {
        IncidentStatus.CLOSED,
        IncidentStatus.REOPENED,
    },
    IncidentStatus.CLOSED: {
        IncidentStatus.REOPENED,
    },
    IncidentStatus.REOPENED: {
        IncidentStatus.INVESTIGATING,
        IncidentStatus.TRIAGED,
        IncidentStatus.CLOSED,
    },
}


class InvalidTransitionError(ValueError):
    """Raised when an incident status transition violates the lifecycle policy."""


class MissingJustificationError(ValueError):
    """Raised when an action requires a mandatory explanation reason."""


@dataclass
class SecurityIncident:
    """Security Incident entity representing correlated threats or analyst escalations."""

    incident_id: str
    created_at: str
    updated_at: str
    status: IncidentStatus
    severity: str  # "critical" | "high" | "medium" | "low" | "informational"
    attack_family: str
    title: str
    summary: str
    event_ids: list[str]
    assigned_analyst: str | None = None
    resolution_reason: str | None = None
    closed_at: str | None = None
    reopened_at: str | None = None
    status_history: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "status": self.status.value if hasattr(self.status, "value") else str(self.status),
            "severity": self.severity,
            "attack_family": self.attack_family,
            "title": self.title,
            "summary": self.summary,
            "event_ids": list(self.event_ids),
            "assigned_analyst": self.assigned_analyst,
            "resolution_reason": self.resolution_reason,
            "closed_at": self.closed_at,
            "reopened_at": self.reopened_at,
            "status_history": list(self.status_history),
        }


class IncidentManager:
    """Thread-safe manager for incident creation, transitions, and analyst assignments."""

    def __init__(
        self,
        db: TelemetryDatabase | None = None,
        audit_logger: AuditLogger | None = None,
        *,
        use_global_db: bool = False,
    ) -> None:
        self._use_global_db = use_global_db or (db is None)
        self._custom_db = db if not self._use_global_db else None
        self._audit_logger = audit_logger
        self._lock = threading.RLock()

    @property
    def _db(self) -> TelemetryDatabase:
        if self._use_global_db or self._custom_db is None:
            return get_global_telemetry_db()
        return self._custom_db

    @property
    def _audit(self) -> AuditLogger:
        if self._audit_logger is not None:
            return self._audit_logger
        return get_global_audit_logger()

    def create_incident(
        self,
        *,
        title: str,
        summary: str,
        severity: str = "medium",
        attack_family: str = "general",
        event_ids: list[str] | None = None,
        actor: str = "system",
        assigned_analyst: str | None = None,
        initial_status: IncidentStatus = IncidentStatus.NEW,
    ) -> SecurityIncident:
        """Create a new security incident and log to audit trail."""
        with self._lock:
            incident_id = f"inc_{uuid.uuid4().hex[:12]}"
            now_iso = datetime.now(timezone.utc).isoformat()

            clean_title = _sanitize_string_value(str(title), max_len=200).strip() or "Security Incident"
            clean_summary = _sanitize_string_value(str(summary), max_len=1000).strip() or "Incident created."
            clean_sev = str(severity).lower().strip()
            if clean_sev not in ("critical", "high", "medium", "low", "informational"):
                clean_sev = "medium"
            clean_family = str(attack_family).lower().strip()[:64] or "general"
            clean_actor = _sanitize_string_value(str(actor), max_len=64).strip() or "system"
            clean_analyst = _sanitize_string_value(str(assigned_analyst), max_len=64).strip() if assigned_analyst else None

            cleaned_events = [str(eid).strip() for eid in (event_ids or []) if str(eid).strip()]

            initial_history = [{
                "timestamp": now_iso,
                "from_status": None,
                "to_status": initial_status.value,
                "actor": clean_actor,
                "reason": "Initial incident creation",
            }]

            incident = SecurityIncident(
                incident_id=incident_id,
                created_at=now_iso,
                updated_at=now_iso,
                status=initial_status,
                severity=clean_sev,
                attack_family=clean_family,
                title=clean_title,
                summary=clean_summary,
                event_ids=cleaned_events,
                assigned_analyst=clean_analyst,
                resolution_reason=None,
                closed_at=None,
                reopened_at=None,
                status_history=initial_history,
            )

            # Persist to database
            self._db.insert_incident(incident.to_dict())

            # Record in cryptographic audit trail
            self._audit.record_action(
                actor=clean_actor,
                action="INCIDENT_CREATED",
                entity_type="incident",
                entity_id=incident_id,
                state_before=None,
                state_after=initial_status.value,
                reason=f"Created incident with severity {clean_sev}",
                related_id=cleaned_events[0] if cleaned_events else None,
            )

            return incident

    def transition_status(
        self,
        incident_id: str,
        new_status: IncidentStatus | str,
        *,
        actor: str,
        reason: str | None = None,
    ) -> SecurityIncident:
        """Transition incident to a new lifecycle state with strict validation."""
        with self._lock:
            incident_data = self._db.get_incident(incident_id)
            if incident_data is None:
                raise KeyError(f"Incident '{incident_id}' not found.")

            current_status = IncidentStatus(incident_data["status"])
            target_status = IncidentStatus(new_status)

            if target_status == current_status:
                raise InvalidTransitionError(f"Incident '{incident_id}' is already in state '{current_status.value}'.")

            allowed_targets = ALLOWED_INCIDENT_TRANSITIONS.get(current_status, set())
            if target_status not in allowed_targets:
                allowed_str = ", ".join(s.value for s in allowed_targets) or "None"
                raise InvalidTransitionError(
                    f"Invalid transition for incident '{incident_id}' from '{current_status.value}' to '{target_status.value}'. Allowed: [{allowed_str}]."
                )

            # Mandatory justification rules
            clean_reason = _sanitize_string_value(str(reason), max_len=500).strip() if reason else ""
            if target_status == IncidentStatus.REOPENED and not clean_reason:
                raise MissingJustificationError("Reopening an incident requires a non-empty explanation reason.")
            if target_status == IncidentStatus.RESOLVED and not clean_reason:
                raise MissingJustificationError("Resolving an incident requires a documented resolution reason.")

            now_iso = datetime.now(timezone.utc).isoformat()
            clean_actor = _sanitize_string_value(str(actor), max_len=64).strip() or "system"

            # Parse and append history
            history = incident_data.get("status_history", [])
            if isinstance(history, str):
                try:
                    history = json.loads(history)
                except Exception:
                    history = []

            history.append({
                "timestamp": now_iso,
                "from_status": current_status.value,
                "to_status": target_status.value,
                "actor": clean_actor,
                "reason": clean_reason or f"Transitioned to {target_status.value}",
            })

            updates: dict[str, Any] = {
                "status": target_status.value,
                "updated_at": now_iso,
                "status_history": json.dumps(history),
            }

            if target_status == IncidentStatus.RESOLVED:
                updates["resolution_reason"] = clean_reason
            elif target_status == IncidentStatus.CLOSED:
                updates["closed_at"] = now_iso
            elif target_status == IncidentStatus.REOPENED:
                updates["reopened_at"] = now_iso

            self._db.update_incident(incident_id, updates)

            # Audit log
            self._audit.record_action(
                actor=clean_actor,
                action="INCIDENT_STATUS_TRANSITION",
                entity_type="incident",
                entity_id=incident_id,
                state_before=current_status.value,
                state_after=target_status.value,
                reason=clean_reason or f"Transitioned to {target_status.value}",
            )

            updated_data = self._db.get_incident(incident_id)
            return self._dict_to_incident(updated_data)

    def assign_analyst(
        self,
        incident_id: str,
        analyst_id: str | None,
        *,
        actor: str,
    ) -> SecurityIncident:
        """Assign or reassign an analyst to an incident."""
        with self._lock:
            incident_data = self._db.get_incident(incident_id)
            if incident_data is None:
                raise KeyError(f"Incident '{incident_id}' not found.")

            clean_analyst = _sanitize_string_value(str(analyst_id), max_len=64).strip() if analyst_id else None
            now_iso = datetime.now(timezone.utc).isoformat()

            self._db.update_incident(incident_id, {
                "assigned_analyst": clean_analyst,
                "updated_at": now_iso,
            })

            self._audit.record_action(
                actor=actor,
                action="INCIDENT_ANALYST_ASSIGNED",
                entity_type="incident",
                entity_id=incident_id,
                state_before=incident_data.get("assigned_analyst"),
                state_after=clean_analyst,
                reason=f"Assigned analyst '{clean_analyst}'",
            )

            updated_data = self._db.get_incident(incident_id)
            return self._dict_to_incident(updated_data)

    def add_event_to_incident(
        self,
        incident_id: str,
        event_id: str,
        *,
        actor: str,
    ) -> SecurityIncident:
        """Link an additional security event to an existing incident."""
        with self._lock:
            incident_data = self._db.get_incident(incident_id)
            if incident_data is None:
                raise KeyError(f"Incident '{incident_id}' not found.")

            eids = incident_data.get("event_ids", [])
            if isinstance(eids, str):
                try:
                    eids = json.loads(eids)
                except Exception:
                    eids = []

            clean_eid = str(event_id).strip()
            if clean_eid and clean_eid not in eids:
                eids.append(clean_eid)
                now_iso = datetime.now(timezone.utc).isoformat()
                self._db.update_incident(incident_id, {
                    "event_ids": json.dumps(eids),
                    "updated_at": now_iso,
                })
                self._audit.record_action(
                    actor=actor,
                    action="INCIDENT_EVENT_LINKED",
                    entity_type="incident",
                    entity_id=incident_id,
                    state_before=None,
                    state_after=clean_eid,
                    reason=f"Linked event {clean_eid}",
                    related_id=clean_eid,
                )

            updated_data = self._db.get_incident(incident_id)
            return self._dict_to_incident(updated_data)

    def get_incident(self, incident_id: str) -> SecurityIncident | None:
        """Fetch incident by ID."""
        with self._lock:
            data = self._db.get_incident(incident_id)
            return self._dict_to_incident(data) if data else None

    def query_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[SecurityIncident], int]:
        """Query incidents with filtering and pagination."""
        with self._lock:
            rows, total = self._db.query_incidents(
                status=status,
                severity=severity,
                limit=limit,
                offset=offset,
            )
            return [self._dict_to_incident(r) for r in rows], total

    def get_incident_summary(self) -> dict[str, Any]:
        """Return counts of incidents grouped by status and summary totals."""
        with self._lock:
            by_status = self._db.get_incident_summary()
            total = sum(by_status.values())
            open_count = sum(v for k, v in by_status.items() if k not in ("RESOLVED", "CLOSED"))
            return {
                "total_incidents": total,
                "open_incidents": open_count,
                "by_status": by_status,
                **by_status,
            }

    @staticmethod
    def _dict_to_incident(d: dict[str, Any]) -> SecurityIncident:
        raw_status = d["status"]
        status = IncidentStatus(raw_status) if raw_status in IncidentStatus._value2member_map_ else IncidentStatus.NEW

        event_ids = d.get("event_ids", [])
        if isinstance(event_ids, str):
            try:
                event_ids = json.loads(event_ids)
            except Exception:
                event_ids = []

        history = d.get("status_history", [])
        if isinstance(history, str):
            try:
                history = json.loads(history)
            except Exception:
                history = []

        return SecurityIncident(
            incident_id=d["incident_id"],
            created_at=d["created_at"],
            updated_at=d["updated_at"],
            status=status,
            severity=d["severity"],
            attack_family=d["attack_family"],
            title=d["title"],
            summary=d["summary"],
            event_ids=event_ids,
            assigned_analyst=d.get("assigned_analyst"),
            resolution_reason=d.get("resolution_reason"),
            closed_at=d.get("closed_at"),
            reopened_at=d.get("reopened_at"),
            status_history=history,
        )


# Global singleton
_GLOBAL_INCIDENT_MANAGER: IncidentManager | None = None
_GLOBAL_INCIDENT_LOCK = threading.Lock()


def get_global_incident_manager() -> IncidentManager:
    """Retrieve global IncidentManager singleton."""
    global _GLOBAL_INCIDENT_MANAGER
    with _GLOBAL_INCIDENT_LOCK:
        if _GLOBAL_INCIDENT_MANAGER is None:
            _GLOBAL_INCIDENT_MANAGER = IncidentManager(use_global_db=True)
        return _GLOBAL_INCIDENT_MANAGER


def reset_global_incident_manager(mgr: IncidentManager | None = None) -> None:
    """Reset global IncidentManager for tests."""
    global _GLOBAL_INCIDENT_MANAGER
    with _GLOBAL_INCIDENT_LOCK:
        _GLOBAL_INCIDENT_MANAGER = mgr
