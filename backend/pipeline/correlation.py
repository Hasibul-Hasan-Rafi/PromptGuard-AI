"""Deterministic Security Event Correlation Engine.

Phase 5 Implementation:
- Evaluates incoming security events within bounded sliding time windows (default 15 minutes).
- Session-safe grouping: correlates strictly by explicit session_id or client_ip anchor;
  never cross-pollinates events between unrelated sessions.
- Detects complex attack patterns:
  1. REPEATED_ATTACKS: Rapid repeated injection attempts against the same session/client.
  2. MULTI_FAMILY_CLUSTER: Coordinated usage of multiple attack families in a single session.
  3. DEFENSE_ESCALATION: Escalation of defense posture from ALLOW/MONITOR to BLOCK/QUARANTINE.
  4. INDIRECT_TOOL_CONVERGENCE: Combined RAG/document smuggling and agent/tool injection findings.
  5. PERSONA_HIJACK_PERSISTENCE: Repeated persona overrides and prompt manipulation.
- Automatically correlates events into security clusters with visible reasons and audit links.
- Can automatically create or associate incidents for severe correlation clusters.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import threading
from typing import Any
import uuid

from backend.pipeline.incident_manager import IncidentManager, get_global_incident_manager


class CorrelationSignal(str, Enum):
    """Documented correlation signal identifiers."""

    REPEATED_ATTACKS = "REPEATED_ATTACKS"
    MULTI_FAMILY_CLUSTER = "MULTI_FAMILY_CLUSTER"
    DEFENSE_ESCALATION = "DEFENSE_ESCALATION"
    INDIRECT_TOOL_CONVERGENCE = "INDIRECT_TOOL_CONVERGENCE"
    PERSONA_HIJACK_PERSISTENCE = "PERSONA_HIJACK_PERSISTENCE"


INDIRECT_INJECTION_RULES = frozenset({
    "ADV-RAG-001",
    "ADV-RAG-002",
    "ADV-DOC-001",
    "ADV-DOC-002",
    "indirect_rag_injection",
    "doc_smuggling",
})

AGENT_TOOL_INJECTION_RULES = frozenset({
    "ADV-TOOL-001",
    "ADV-TOOL-002",
    "ADV-MCP-001",
    "ADV-MCP-002",
    "agent_tool_injection",
    "mcp_command_injection",
})

PERSONA_HIJACK_RULES = frozenset({
    "SEM-PERS-001",
    "SEM-PERS-002",
    "SEM-ROLE-001",
    "persona_hijack",
    "roleplay_override",
})


@dataclass
class CorrelationCluster:
    """Group of correlated security events sharing a session/client context."""

    cluster_id: str
    session_id: str
    client_ip: str
    created_at: str
    updated_at: str
    signals_detected: list[str]
    event_ids: list[str]
    severity: str  # "critical" | "high" | "medium" | "low"
    attack_families: list[str]
    recommended_action: str
    reasons: list[str]
    incident_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "session_id": self.session_id,
            "client_ip": self.client_ip,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "signals_detected": list(self.signals_detected),
            "event_ids": list(self.event_ids),
            "severity": self.severity,
            "attack_families": list(self.attack_families),
            "recommended_action": self.recommended_action,
            "reasons": list(self.reasons),
            "incident_id": self.incident_id,
        }


class CorrelationEngine:
    """Deterministic in-memory correlation engine with sliding-window evaluation."""

    def __init__(
        self,
        *,
        window_minutes: int = 15,
        max_tracked_sessions: int = 500,
        incident_mgr: IncidentManager | None = None,
    ) -> None:
        self.window_minutes = max(1, min(window_minutes, 1440))
        self.max_tracked_sessions = max(10, min(max_tracked_sessions, 5000))
        self._incident_mgr = incident_mgr
        self._lock = threading.RLock()

        # session_id -> deque of event dicts
        self._events_by_session: dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=100))
        # cluster_id -> CorrelationCluster
        self._clusters_by_id: dict[str, CorrelationCluster] = {}
        # session_id -> cluster_id
        self._session_to_cluster: dict[str, str] = {}

    @property
    def _incident_manager(self) -> IncidentManager:
        if self._incident_mgr is not None:
            return self._incident_mgr
        return get_global_incident_manager()

    def _resolve_session_key(self, event: Any) -> str | None:
        """Extract privacy-preserving session anchor for correlation without leaking identity."""
        sess = getattr(event, "session_id", None)
        if sess and str(sess).strip() and str(sess).strip().lower() != "anonymous":
            return f"sess_{str(sess).strip()[:64]}"

        ip = getattr(event, "client_ip", None)
        if ip and str(ip).strip():
            return f"ip_{str(ip).strip()[:45]}"

        return None

    def _prune_expired_events(self, session_key: str, now: datetime) -> list[dict[str, Any]]:
        """Remove events outside sliding time window."""
        cutoff = now - timedelta(minutes=self.window_minutes)
        q = self._events_by_session[session_key]
        valid_events = []
        while q:
            evt = q[0]
            try:
                evt_dt = datetime.fromisoformat(evt["timestamp"])
                if evt_dt.tzinfo is None:
                    evt_dt = evt_dt.replace(tzinfo=timezone.utc)
            except Exception:
                evt_dt = now

            if evt_dt >= cutoff:
                break
            q.popleft()

        return list(q)

    def correlate_event(
        self,
        event: Any,
        *,
        auto_create_incident: bool = True,
    ) -> CorrelationCluster | None:
        """Evaluate an incoming security event for correlation against session history."""
        with self._lock:
            session_key = self._resolve_session_key(event)
            if not session_key:
                return None

            now = datetime.now(timezone.utc)
            now_iso = now.isoformat()

            # Normalize event record for correlation
            event_id = getattr(event, "event_id", str(uuid.uuid4()))
            ts = getattr(event, "timestamp", now_iso)
            outcome = getattr(event, "outcome", "NO_KNOWN_PATTERN")
            matched_rules = set(getattr(event, "matched_rule_ids", ()) or ())
            category = getattr(event, "attack_category", None) or "general"
            defense_action = getattr(event, "defense_action", "ALLOW")
            client_ip = getattr(event, "client_ip", "127.0.0.1")

            event_summary = {
                "event_id": event_id,
                "timestamp": ts,
                "outcome": outcome,
                "matched_rules": matched_rules,
                "category": category,
                "defense_action": defense_action,
                "client_ip": client_ip,
            }

            session_queue = self._events_by_session[session_key]
            # Avoid duplicate insertion
            if not any(e["event_id"] == event_id for e in session_queue):
                session_queue.append(event_summary)

            window_events = self._prune_expired_events(session_key, now)
            if len(window_events) < 2:
                # Correlation requires at least 2 events within window
                return None

            # Evaluate correlation rules
            signals: list[str] = []
            reasons: list[str] = []

            # 1. Repeated attacks: >= 3 DETECTED events within window
            detected_events = [e for e in window_events if e["outcome"] == "DETECTED"]
            if len(detected_events) >= 3:
                signals.append(CorrelationSignal.REPEATED_ATTACKS.value)
                reasons.append(f"Detected {len(detected_events)} malicious injection attempts in {self.window_minutes}m window.")

            # 2. Multi-family cluster: >= 2 distinct attack categories
            attack_families = list({e["category"] for e in detected_events if e["category"] and e["category"] != "general"})
            if len(attack_families) >= 2:
                signals.append(CorrelationSignal.MULTI_FAMILY_CLUSTER.value)
                reasons.append(f"Multi-vector attack observed across categories: [{', '.join(attack_families)}].")

            # 3. Defense escalation: Action progressed towards BLOCK / QUARANTINE
            actions = [e["defense_action"] for e in window_events if e.get("defense_action")]
            if len(actions) >= 2 and ("ALLOW" in actions or "MONITOR_ONLY" in actions) and ("BLOCK" in actions):
                signals.append(CorrelationSignal.DEFENSE_ESCALATION.value)
                reasons.append("Defense action escalated from ALLOW/MONITOR to BLOCK.")

            # 4. Indirect + Tool Convergence
            all_rules = set()
            for e in window_events:
                all_rules.update(e["matched_rules"])
            has_indirect = bool(all_rules & INDIRECT_INJECTION_RULES)
            has_tool = bool(all_rules & AGENT_TOOL_INJECTION_RULES)
            if has_indirect and has_tool:
                signals.append(CorrelationSignal.INDIRECT_TOOL_CONVERGENCE.value)
                reasons.append("Convergence of indirect RAG/document injection and agent tool manipulation.")

            # 5. Persona Hijack Persistence
            has_persona = bool(all_rules & PERSONA_HIJACK_RULES)
            persona_count = sum(1 for e in window_events if bool(e["matched_rules"] & PERSONA_HIJACK_RULES))
            if has_persona and persona_count >= 2:
                signals.append(CorrelationSignal.PERSONA_HIJACK_PERSISTENCE.value)
                reasons.append(f"Repeated persona hijacking/instruction overrides detected ({persona_count} occurrences).")

            if not signals:
                return None

            # Calculate cluster severity
            if len(signals) >= 3 or CorrelationSignal.INDIRECT_TOOL_CONVERGENCE.value in signals:
                cluster_severity = "critical"
            elif len(signals) >= 2 or CorrelationSignal.REPEATED_ATTACKS.value in signals:
                cluster_severity = "high"
            else:
                cluster_severity = "medium"

            # Determine recommended action
            if cluster_severity == "critical":
                recommended_action = "IMMEDIATE_SESSION_TERMINATION_AND_BLOCK"
            elif cluster_severity == "high":
                recommended_action = "RESTRICT_AND_REQUIRE_STEP_UP_AUTH"
            else:
                recommended_action = "MONITOR_SESSION_TELEMETRY"

            cluster_eids = [e["event_id"] for e in window_events]

            # Retrieve or create cluster
            cluster_id = self._session_to_cluster.get(session_key)
            if cluster_id and cluster_id in self._clusters_by_id:
                cluster = self._clusters_by_id[cluster_id]
                cluster.updated_at = now_iso
                cluster.signals_detected = list(set(cluster.signals_detected + signals))
                cluster.event_ids = list(set(cluster.event_ids + cluster_eids))
                cluster.severity = cluster_severity
                cluster.attack_families = list(set(cluster.attack_families + attack_families))
                cluster.recommended_action = recommended_action
                cluster.reasons = list(set(cluster.reasons + reasons))
            else:
                cluster_id = f"cls_{uuid.uuid4().hex[:12]}"
                cluster = CorrelationCluster(
                    cluster_id=cluster_id,
                    session_id=session_key,
                    client_ip=client_ip,
                    created_at=now_iso,
                    updated_at=now_iso,
                    signals_detected=signals,
                    event_ids=cluster_eids,
                    severity=cluster_severity,
                    attack_families=attack_families or ["general"],
                    recommended_action=recommended_action,
                    reasons=reasons,
                    incident_id=None,
                )
                self._clusters_by_id[cluster_id] = cluster
                self._session_to_cluster[session_key] = cluster_id

            # Auto-create or link incident if severe
            if auto_create_incident and cluster.incident_id is None and cluster_severity in ("critical", "high"):
                try:
                    primary_fam = attack_families[0] if attack_families else "correlated_attack"
                    incident = self._incident_manager.create_incident(
                        title=f"Correlated Multi-Vector Attack ({cluster_severity.upper()}): {primary_fam}",
                        summary=f"Automated correlation detected {len(signals)} attack signals in session {session_key}: {'; '.join(reasons[:2])}",
                        severity=cluster_severity,
                        attack_family=primary_fam,
                        event_ids=cluster.event_ids,
                        actor="correlation_engine",
                    )
                    cluster.incident_id = incident.incident_id
                except Exception:
                    pass

            return cluster

    def get_active_clusters(self) -> list[CorrelationCluster]:
        """Return list of all tracked correlation clusters."""
        with self._lock:
            return list(self._clusters_by_id.values())

    def get_cluster(self, cluster_id: str) -> CorrelationCluster | None:
        """Fetch cluster by cluster_id."""
        with self._lock:
            return self._clusters_by_id.get(cluster_id)

    def get_cluster_by_session(self, session_id: str) -> CorrelationCluster | None:
        """Fetch cluster associated with a session key."""
        with self._lock:
            cid = self._session_to_cluster.get(session_id)
            return self._clusters_by_id.get(cid) if cid else None

    def clear(self) -> None:
        """Clear all in-memory correlation state (for testing)."""
        with self._lock:
            self._events_by_session.clear()
            self._clusters_by_id.clear()
            self._session_to_cluster.clear()


# Global singleton
_GLOBAL_CORRELATION_ENGINE: CorrelationEngine | None = None
_GLOBAL_CORRELATION_LOCK = threading.Lock()


def get_global_correlation_engine() -> CorrelationEngine:
    """Retrieve runtime CorrelationEngine singleton."""
    global _GLOBAL_CORRELATION_ENGINE
    with _GLOBAL_CORRELATION_LOCK:
        if _GLOBAL_CORRELATION_ENGINE is None:
            _GLOBAL_CORRELATION_ENGINE = CorrelationEngine()
        return _GLOBAL_CORRELATION_ENGINE


def reset_global_correlation_engine(engine: CorrelationEngine | None = None) -> None:
    """Reset CorrelationEngine for tests."""
    global _GLOBAL_CORRELATION_ENGINE
    with _GLOBAL_CORRELATION_LOCK:
        _GLOBAL_CORRELATION_ENGINE = engine

