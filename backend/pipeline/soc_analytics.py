"""SOC Analytics and Operational Performance Metrics.

Phase 5 Implementation:
- Calculates real-time SOC security and operational performance metrics using actual database records.
- Honest metrics reporting: clearly distinguishes between 0, unavailable states, and missing denominators.
- Computes MTTA (Mean Time to Acknowledge), MTTR (Mean Time to Resolve), and Review Queue Age
  with explicit denominators and formulas.
- Never fabricates probability scores, synthetic latency values, or fake analyst activity.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import sqlite3
import threading
from typing import Any

from backend.pipeline.telemetry_db import TelemetryDatabase, get_global_telemetry_db


def _parse_iso(ts_str: str | None) -> datetime | None:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(str(ts_str).strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


class SOCAnalyticsCalculator:
    """Calculates security operations and incident metrics from persistent telemetry."""

    def __init__(self, db: TelemetryDatabase | None = None, *, use_global_db: bool = False) -> None:
        self._use_global_db = use_global_db or (db is None)
        self._custom_db = db if not self._use_global_db else None
        self._lock = threading.RLock()

    @property
    def _db(self) -> TelemetryDatabase:
        if self._use_global_db or self._custom_db is None:
            return get_global_telemetry_db()
        return self._custom_db

    def compute_all_metrics(
        self,
        *,
        time_range: str | None = None,
        since_timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Compute comprehensive SOC metrics over persistent records."""
        with self._lock:
            db = self._db
            conn = db._conn
            if conn is None:
                return {"status": "unavailable", "reason": "Database connection offline"}

            cur = conn.cursor()

            time_filter = ""
            params: list[Any] = []
            if since_timestamp:
                time_filter = " WHERE timestamp >= ?"
                params.append(since_timestamp)

            # 1. Total events
            cur.execute(f"SELECT COUNT(*) FROM security_events{time_filter};", tuple(params))
            total_events = cur.fetchone()[0]

            # 2. Events by outcome (detection status)
            cur.execute(
                f"SELECT outcome, COUNT(*) FROM security_events{time_filter} GROUP BY outcome;",
                tuple(params),
            )
            events_by_status = {str(row[0]): int(row[1]) for row in cur.fetchall()}

            # 3. Events by defense action
            cur.execute(
                f"SELECT COALESCE(defense_action, 'UNKNOWN'), COUNT(*) FROM security_events{time_filter} GROUP BY defense_action;",
                tuple(params),
            )
            events_by_action = {str(row[0]): int(row[1]) for row in cur.fetchall()}

            # 4. Events by severity (risk_level)
            cur.execute(
                f"SELECT COALESCE(risk_level, 'unknown'), COUNT(*) FROM security_events{time_filter} GROUP BY risk_level;",
                tuple(params),
            )
            events_by_severity = {str(row[0]).lower(): int(row[1]) for row in cur.fetchall()}

            # 5. Events by attack family
            cur.execute(
                f"SELECT COALESCE(attack_category, 'unspecified'), COUNT(*) FROM security_events{time_filter} GROUP BY attack_category;",
                tuple(params),
            )
            events_by_family = {str(row[0]): int(row[1]) for row in cur.fetchall()}

            # 6. Blocked vs Allowed
            blocked_count = events_by_action.get("BLOCK", 0)
            allowed_count = events_by_action.get("ALLOW", 0)
            sanitized_count = events_by_action.get("SANITIZE_AND_FORWARD", 0)
            monitored_count = events_by_action.get("MONITOR_ONLY", 0)

            # 7. False-positive feedback count
            cur.execute("SELECT COUNT(*) FROM feedback_records WHERE label = 'FALSE_POSITIVE';")
            fp_row = cur.fetchone()
            fp_count = int(fp_row[0]) if fp_row else 0

            # 8. Quarantine counts
            cur.execute("SELECT status, COUNT(*) FROM quarantine_review_queue GROUP BY status;")
            q_rows = cur.fetchall()
            quarantine_by_status = {str(row[0]): int(row[1]) for row in q_rows}
            pending_reviews = sum(
                quarantine_by_status.get(s, 0) for s in ("PENDING", "PENDING_REVIEW", "QUARANTINED", "UNDER_REVIEW")
            )
            released_items = sum(
                quarantine_by_status.get(s, 0) for s in ("APPROVED", "RELEASE_APPROVED", "RELEASED")
            )

            # 9. Incident lifecycle counts
            try:
                cur.execute("SELECT status, COUNT(*) FROM security_incidents GROUP BY status;")
                inc_rows = cur.fetchall()
                incidents_by_status = {str(row[0]): int(row[1]) for row in inc_rows}
            except sqlite3.OperationalError:
                incidents_by_status = {}

            open_incidents = sum(
                incidents_by_status.get(s, 0)
                for s in ("NEW", "TRIAGED", "INVESTIGATING", "CONTAINED", "REOPENED")
            )
            resolved_incidents = incidents_by_status.get("RESOLVED", 0)
            closed_incidents = incidents_by_status.get("CLOSED", 0)

            # 10. MTTA Calculation
            mtta_metric = self._compute_mtta(cur)

            # 11. MTTR Calculation
            mttr_metric = self._compute_mttr(cur)

            # 12. Review Queue Age
            queue_age_metric = self._compute_queue_age(cur)

            return {
                "total_events": total_events,
                "events_by_status": events_by_status,
                "events_by_defense_action": events_by_action,
                "events_by_severity": events_by_severity,
                "events_by_family": events_by_family,
                "blocked_vs_allowed": {
                    "blocked": blocked_count,
                    "allowed": allowed_count,
                    "sanitized": sanitized_count,
                    "monitored": monitored_count,
                },
                "pending_analyst_reviews": pending_reviews,
                "open_incidents": open_incidents,
                "resolved_incidents": resolved_incidents,
                "closed_incidents": closed_incidents,
                "false_positive_feedback_count": fp_count,
                "quarantine_summary": {
                    "by_status": quarantine_by_status,
                    "pending_reviews": pending_reviews,
                    "released_items": released_items,
                },
                "incidents_summary": incidents_by_status,
                "operational_performance": {
                    "mtta": mtta_metric,
                    "mttr": mttr_metric,
                    "review_queue_age": queue_age_metric,
                },
                "calculated_at": datetime.now(timezone.utc).isoformat(),
            }

    def _compute_mtta(self, cur: sqlite3.Cursor) -> dict[str, Any]:
        """Compute Mean Time to Acknowledge (MTTA).

        Definition: Mean elapsed seconds between incident creation and first status transition
        away from NEW (e.g. to TRIAGED or INVESTIGATING).
        """
        try:
            cur.execute("SELECT created_at, status_history FROM security_incidents;")
            rows = cur.fetchall()
        except sqlite3.OperationalError:
            rows = []

        durations_seconds: list[float] = []

        for row in rows:
            created_dt = _parse_iso(row[0])
            if not created_dt:
                continue

            hist_raw = row[1]
            try:
                hist = json.loads(hist_raw) if isinstance(hist_raw, str) else hist_raw
            except Exception:
                hist = []

            # Find first transition from NEW to an acknowledged state
            for entry in hist:
                from_s = entry.get("from_status")
                to_s = entry.get("to_status")
                if from_s == "NEW" and to_s in ("TRIAGED", "INVESTIGATING", "CONTAINED", "RESOLVED", "CLOSED"):
                    ack_dt = _parse_iso(entry.get("timestamp"))
                    if ack_dt and ack_dt >= created_dt:
                        durations_seconds.append((ack_dt - created_dt).total_seconds())
                        break

        denominator = len(durations_seconds)
        if denominator == 0:
            return {
                "available": False,
                "value_seconds": None,
                "value_minutes": None,
                "value_display": "N/A (No acknowledged incidents)",
                "denominator": 0,
                "formula": "sum(acknowledged_timestamp - created_at) / count(acknowledged_incidents)",
            }

        mean_sec = sum(durations_seconds) / denominator
        return {
            "available": True,
            "value_seconds": round(mean_sec, 2),
            "value_minutes": round(mean_sec / 60.0, 2),
            "value_display": f"{round(mean_sec / 60.0, 1)}m" if mean_sec >= 60 else f"{round(mean_sec, 1)}s",
            "denominator": denominator,
            "formula": "sum(acknowledged_timestamp - created_at) / count(acknowledged_incidents)",
        }

    def _compute_mttr(self, cur: sqlite3.Cursor) -> dict[str, Any]:
        """Compute Mean Time to Resolve (MTTR).

        Definition: Mean elapsed seconds between incident creation and RESOLVED or CLOSED status.
        """
        try:
            cur.execute("SELECT created_at, closed_at, updated_at, status FROM security_incidents WHERE status IN ('RESOLVED', 'CLOSED');")
            rows = cur.fetchall()
        except sqlite3.OperationalError:
            rows = []

        durations_seconds: list[float] = []

        for row in rows:
            created_dt = _parse_iso(row[0])
            resolved_dt = _parse_iso(row[1]) or _parse_iso(row[2])
            if created_dt and resolved_dt and resolved_dt >= created_dt:
                durations_seconds.append((resolved_dt - created_dt).total_seconds())

        denominator = len(durations_seconds)
        if denominator == 0:
            return {
                "available": False,
                "value_seconds": None,
                "value_hours": None,
                "value_display": "N/A (No resolved incidents)",
                "denominator": 0,
                "formula": "sum(resolution_timestamp - created_at) / count(resolved_incidents)",
            }

        mean_sec = sum(durations_seconds) / denominator
        mean_hours = mean_sec / 3600.0
        return {
            "available": True,
            "value_seconds": round(mean_sec, 2),
            "value_hours": round(mean_hours, 2),
            "value_display": f"{round(mean_hours, 1)}h" if mean_hours >= 1 else f"{round(mean_sec / 60.0, 1)}m",
            "denominator": denominator,
            "formula": "sum(resolution_timestamp - created_at) / count(resolved_incidents)",
        }

    def _compute_queue_age(self, cur: sqlite3.Cursor) -> dict[str, Any]:
        """Compute distribution of pending quarantine review item ages."""
        cur.execute("""
            SELECT created_at FROM quarantine_review_queue
            WHERE status IN ('PENDING', 'PENDING_REVIEW', 'QUARANTINED', 'UNDER_REVIEW');
        """)
        rows = cur.fetchall()

        now = datetime.now(timezone.utc)
        ages_hours: list[float] = []

        for row in rows:
            created_dt = _parse_iso(row[0])
            if created_dt and now >= created_dt:
                age_h = (now - created_dt).total_seconds() / 3600.0
                ages_hours.append(age_h)

        pending_count = len(ages_hours)
        if pending_count == 0:
            return {
                "available": True,
                "pending_count": 0,
                "avg_age_hours": 0.0,
                "max_age_hours": 0.0,
                "min_age_hours": 0.0,
                "value_display": "0 pending items",
            }

        avg_age = sum(ages_hours) / pending_count
        max_age = max(ages_hours)
        min_age = min(ages_hours)

        return {
            "available": True,
            "pending_count": pending_count,
            "avg_age_hours": round(avg_age, 2),
            "max_age_hours": round(max_age, 2),
            "min_age_hours": round(min_age, 2),
            "value_display": f"Avg {round(avg_age, 1)}h (Max {round(max_age, 1)}h)",
        }


# Global singleton
_GLOBAL_SOC_ANALYTICS: SOCAnalyticsCalculator | None = None
_GLOBAL_ANALYTICS_LOCK = threading.Lock()


def get_global_soc_analytics() -> SOCAnalyticsCalculator:
    """Retrieve runtime SOCAnalyticsCalculator singleton."""
    global _GLOBAL_SOC_ANALYTICS
    with _GLOBAL_ANALYTICS_LOCK:
        if _GLOBAL_SOC_ANALYTICS is None:
            _GLOBAL_SOC_ANALYTICS = SOCAnalyticsCalculator(use_global_db=True)
        return _GLOBAL_SOC_ANALYTICS


def reset_global_soc_analytics(calc: SOCAnalyticsCalculator | None = None) -> None:
    """Reset singleton for testing."""
    global _GLOBAL_SOC_ANALYTICS
    with _GLOBAL_ANALYTICS_LOCK:
        _GLOBAL_SOC_ANALYTICS = calc

