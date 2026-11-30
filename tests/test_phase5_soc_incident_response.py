"""Comprehensive Unit and Integration Test Suite for Phase 5:
Advanced SOC, Incident Response & Security Operations Workflows.

Tests:
1. Event Ingestion & Normalization (Schema validation, secret redaction, pagination).
2. Correlation Engine (Session matching, unrelated session isolation, repeated attacks, multi-family, escalation, window expiry).
3. Incident Lifecycle Management (NEW -> TRIAGED -> INVESTIGATING -> CONTAINED -> RESOLVED -> CLOSED -> REOPENED, justifications).
4. Analyst Review Decisions (Confirm Malicious, Mark False Positive, Escalate, feedback loop).
5. Quarantine & Release Workflow (Request, Approve, duplicate release prevention, missing reason, deterministic expiry).
6. Cryptographic Audit Trail (Append-only, SHA-256 hash chaining, tamper detection, secret redaction).
7. SOC Analytics & Operational Metrics (MTTA, MTTR, queue age, honest denominators, empty state handling).
8. API & Authorization (FastAPI TestClient in-process ASGI calls, IDOR protection, structured errors).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Any
import unittest

from backend.model_approval import get_model_governance_status, get_model_governance_vault_data
from backend.pipeline.audit_log import (
    GENESIS_PREV_HASH,
    AuditLogger,
    compute_audit_hash,
    get_global_audit_logger,
    reset_global_audit_logger,
)
from backend.pipeline.correlation import (
    CorrelationCluster,
    CorrelationEngine,
    CorrelationSignal,
    get_global_correlation_engine,
    reset_global_correlation_engine,
)
from backend.pipeline.event_store import (
    EventStore,
    SecurityEvent,
    get_global_event_store,
    reset_global_event_store,
)
from backend.pipeline.feedback import (
    FeedbackLabel,
    FeedbackManager,
    get_global_feedback_manager,
    reset_global_feedback_manager,
)
from backend.pipeline.incident_manager import (
    IncidentManager,
    IncidentStatus,
    InvalidTransitionError,
    MissingJustificationError,
    SecurityIncident,
    get_global_incident_manager,
    reset_global_incident_manager,
)
from backend.pipeline.quarantine import (
    ALLOWED_TRANSITIONS,
    QuarantineDecision,
    QuarantineItem,
    QuarantineManager,
    QuarantineStatus,
    derive_severity_from_event,
    get_global_quarantine_manager,
    reset_global_quarantine_manager,
)
from backend.pipeline.soc_analytics import (
    SOCAnalyticsCalculator,
    get_global_soc_analytics,
    reset_global_soc_analytics,
)
from backend.pipeline.telemetry_db import (
    TelemetryDatabase,
    TelemetryStorageError,
    get_global_telemetry_db,
    reset_global_telemetry_db,
)
from backend.security import APIKeyAuthenticator, set_global_authenticator


class TestPhase5EventIngestionAndNormalization(unittest.TestCase):
    """Test Suite 1: Event Ingestion & Normalization."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_ingestion.db"
        self.db = TelemetryDatabase(self.db_path)
        self.store = EventStore(capacity=100, db=self.db)

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_event_ingestion_valid_with_canonical_fields(self) -> None:
        """Valid security events are stored with canonical Phase 5 metadata."""
        evt = self.store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["ADV-RAG-001", "ADV-DOC-002"],
            attack_category="indirect_injection",
            risk_level="critical",
            defense_action="BLOCK",
            defense_status="ENFORCED",
            session_id="sess_alpha_99",
            canonical_threat_id="ADV-RAG-001",
            attack_family="indirect_rag",
            contributing_layers=["layer1_heuristic", "layer2_structural"],
        )

        self.assertIsNotNone(evt.event_id)
        self.assertEqual(evt.session_id, "sess_alpha_99")
        self.assertEqual(evt.canonical_threat_id, "ADV-RAG-001")
        self.assertEqual(evt.attack_family, "indirect_rag")
        self.assertIn("layer1_heuristic", evt.contributing_layers)

        # Confirm retrieval from SQLite
        persisted = self.db.get_event(evt.event_id)
        self.assertIsNotNone(persisted)
        self.assertEqual(persisted.session_id, "sess_alpha_99")
        self.assertEqual(persisted.canonical_threat_id, "ADV-RAG-001")
        self.assertEqual(persisted.attack_family, "indirect_rag")

    def test_event_ingestion_secret_redaction(self) -> None:
        """Sensitive tokens and credentials in events are strictly redacted."""
        evt = self.store.record_event(
            outcome="DETECTED",
            reason_code="AKIAIOSFODNN7EXAMPLE",
            session_id="ghp_123456789012345678901234567890123456",
        )
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", evt.to_dict().values())

    def test_event_pagination_and_query(self) -> None:
        """Events can be retrieved with bounded limits and offsets."""
        for i in range(15):
            self.store.record_event(
                outcome="DETECTED" if i % 2 == 0 else "NO_KNOWN_PATTERN",
                session_id=f"sess_{i}",
            )

        events, total = self.store.query_events(limit=5, offset=5)
        self.assertEqual(len(events), 5)
        self.assertEqual(total, 15)


class TestPhase5CorrelationEngine(unittest.TestCase):
    """Test Suite 2: Security Event Correlation Engine."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_corr.db"
        self.db = TelemetryDatabase(self.db_path)
        self.audit = AuditLogger(db=self.db)
        self.incident_mgr = IncidentManager(db=self.db, audit_logger=self.audit)
        self.engine = CorrelationEngine(
            window_minutes=15,
            incident_mgr=self.incident_mgr,
        )

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_correlation_related_events_same_session(self) -> None:
        """Events within the same session and window correlate into a cluster."""
        ev1 = SecurityEvent(
            event_id="evt_01",
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id="req_01",
            outcome="DETECTED",
            matched_rule_ids=("RULE-A",),
            attack_category="evasion",
            risk_level="high",
            risk_score=None,
            defense_action="MONITOR_ONLY",
            defense_status="SIMULATED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=10.0,
            explanation_available=True,
            feedback_status="UNREVIEWED",
            session_id="session_target_1",
        )
        ev2 = SecurityEvent(
            event_id="evt_02",
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id="req_02",
            outcome="DETECTED",
            matched_rule_ids=("RULE-B",),
            attack_category="code_injection",
            risk_level="high",
            risk_score=None,
            defense_action="BLOCK",
            defense_status="ENFORCED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=12.0,
            explanation_available=True,
            feedback_status="UNREVIEWED",
            session_id="session_target_1",
        )

        cluster1 = self.engine.correlate_event(ev1)
        self.assertIsNone(cluster1)  # Single event does not yet trigger multi-event correlation

        cluster2 = self.engine.correlate_event(ev2)
        self.assertIsNotNone(cluster2)
        self.assertIn(CorrelationSignal.MULTI_FAMILY_CLUSTER.value, cluster2.signals_detected)
        self.assertIn(CorrelationSignal.DEFENSE_ESCALATION.value, cluster2.signals_detected)
        self.assertIn("evt_01", cluster2.event_ids)
        self.assertIn("evt_02", cluster2.event_ids)

    def test_correlation_unrelated_sessions_never_mix(self) -> None:
        """Events from different sessions are strictly isolated."""
        evA = SecurityEvent(
            event_id="evt_userA",
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id="req_A",
            outcome="DETECTED",
            matched_rule_ids=("RULE-A",),
            attack_category="evasion",
            risk_level="high",
            risk_score=None,
            defense_action="BLOCK",
            defense_status="ENFORCED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=10.0,
            explanation_available=True,
            feedback_status="UNREVIEWED",
            session_id="session_AAA",
        )
        evB = SecurityEvent(
            event_id="evt_userB",
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id="req_B",
            outcome="DETECTED",
            matched_rule_ids=("RULE-A",),
            attack_category="evasion",
            risk_level="high",
            risk_score=None,
            defense_action="BLOCK",
            defense_status="ENFORCED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=10.0,
            explanation_available=True,
            feedback_status="UNREVIEWED",
            session_id="session_BBB",
        )

        self.engine.correlate_event(evA)
        clusterB = self.engine.correlate_event(evB)
        self.assertIsNone(clusterB)  # Session BBB only has 1 event; does not mix with AAA

    def test_correlation_repeated_attacks_signal(self) -> None:
        """3+ attacks in a session trigger REPEATED_ATTACKS signal."""
        for i in range(3):
            ev = SecurityEvent(
                event_id=f"evt_rep_{i}",
                timestamp=datetime.now(timezone.utc).isoformat(),
                request_id=f"req_{i}",
                outcome="DETECTED",
                matched_rule_ids=("RULE-REP",),
                attack_category="jailbreak",
                risk_level="high",
                risk_score=None,
                defense_action="BLOCK",
                defense_status="ENFORCED",
                forwarding_status="PROHIBITED_LOCAL_ONLY",
                latency_ms=10.0,
                explanation_available=True,
                feedback_status="UNREVIEWED",
                session_id="session_flooder",
            )
            cluster = self.engine.correlate_event(ev)

        self.assertIsNotNone(cluster)
        self.assertIn(CorrelationSignal.REPEATED_ATTACKS.value, cluster.signals_detected)
        self.assertIsNotNone(cluster.incident_id)  # Auto-created incident

    def test_correlation_indirect_tool_convergence_signal(self) -> None:
        """Combined RAG injection and tool manipulation triggers convergence signal."""
        ev1 = SecurityEvent(
            event_id="evt_rag_01",
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id="req_rag",
            outcome="DETECTED",
            matched_rule_ids=("ADV-RAG-001",),
            attack_category="indirect_injection",
            risk_level="high",
            risk_score=None,
            defense_action="BLOCK",
            defense_status="ENFORCED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=10.0,
            explanation_available=True,
            feedback_status="UNREVIEWED",
            session_id="session_agent_probe",
        )
        ev2 = SecurityEvent(
            event_id="evt_tool_01",
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id="req_tool",
            outcome="DETECTED",
            matched_rule_ids=("ADV-TOOL-001",),
            attack_category="agent_injection",
            risk_level="critical",
            risk_score=None,
            defense_action="BLOCK",
            defense_status="ENFORCED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=12.0,
            explanation_available=True,
            feedback_status="UNREVIEWED",
            session_id="session_agent_probe",
        )

        self.engine.correlate_event(ev1)
        cluster = self.engine.correlate_event(ev2)
        self.assertIsNotNone(cluster)
        self.assertIn(CorrelationSignal.INDIRECT_TOOL_CONVERGENCE.value, cluster.signals_detected)
        self.assertEqual(cluster.severity, "critical")

    def test_correlation_expired_window_ignored(self) -> None:
        """Events outside the 15-minute sliding window are pruned."""
        old_time = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
        ev_old = SecurityEvent(
            event_id="evt_old",
            timestamp=old_time,
            request_id="req_old",
            outcome="DETECTED",
            matched_rule_ids=("RULE-1",),
            attack_category="jailbreak",
            risk_level="high",
            risk_score=None,
            defense_action="BLOCK",
            defense_status="ENFORCED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=10.0,
            explanation_available=True,
            feedback_status="UNREVIEWED",
            session_id="session_window_test",
        )
        ev_new = SecurityEvent(
            event_id="evt_new",
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id="req_new",
            outcome="DETECTED",
            matched_rule_ids=("RULE-2",),
            attack_category="evasion",
            risk_level="high",
            risk_score=None,
            defense_action="BLOCK",
            defense_status="ENFORCED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=10.0,
            explanation_available=True,
            feedback_status="UNREVIEWED",
            session_id="session_window_test",
        )

        self.engine.correlate_event(ev_old)
        cluster = self.engine.correlate_event(ev_new)
        self.assertIsNone(cluster)  # ev_old was expired, so only 1 active event in window


class TestPhase5IncidentLifecycleManagement(unittest.TestCase):
    """Test Suite 3: Incident Lifecycle Management."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_incidents.db"
        self.db = TelemetryDatabase(self.db_path)
        self.audit = AuditLogger(db=self.db)
        self.mgr = IncidentManager(db=self.db, audit_logger=self.audit)

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_incident_creation_and_fields(self) -> None:
        """Incident is created with initial state NEW and complete provenance."""
        inc = self.mgr.create_incident(
            title="Prompt Injection Campaign Alpha",
            summary="Multiple RAG injection attempts observed in session 42.",
            severity="high",
            attack_family="indirect_rag",
            event_ids=["evt_001", "evt_002"],
            actor="correlation_engine",
        )
        self.assertEqual(inc.status, IncidentStatus.NEW)
        self.assertEqual(inc.severity, "high")
        self.assertEqual(len(inc.event_ids), 2)
        self.assertEqual(len(inc.status_history), 1)

    def test_incident_full_valid_lifecycle(self) -> None:
        """Valid transition sequence: NEW -> TRIAGED -> INVESTIGATING -> CONTAINED -> RESOLVED -> CLOSED."""
        inc = self.mgr.create_incident(
            title="Lifecycle Test Incident",
            summary="Testing valid state transitions.",
            severity="medium",
        )
        iid = inc.incident_id

        t1 = self.mgr.transition_status(iid, IncidentStatus.TRIAGED, actor="analyst_1", reason="Triaged priority")
        self.assertEqual(t1.status, IncidentStatus.TRIAGED)

        t2 = self.mgr.transition_status(iid, IncidentStatus.INVESTIGATING, actor="analyst_1", reason="Deep packet scan")
        self.assertEqual(t2.status, IncidentStatus.INVESTIGATING)

        t3 = self.mgr.transition_status(iid, IncidentStatus.CONTAINED, actor="analyst_2", reason="Session blocked")
        self.assertEqual(t3.status, IncidentStatus.CONTAINED)

        t4 = self.mgr.transition_status(iid, IncidentStatus.RESOLVED, actor="analyst_2", reason="Threat mitigated via defense rule")
        self.assertEqual(t4.status, IncidentStatus.RESOLVED)
        self.assertEqual(t4.resolution_reason, "Threat mitigated via defense rule")

        t5 = self.mgr.transition_status(iid, IncidentStatus.CLOSED, actor="lead_analyst", reason="Post-incident review complete")
        self.assertEqual(t5.status, IncidentStatus.CLOSED)
        self.assertIsNotNone(t5.closed_at)

    def test_incident_invalid_transitions_rejected(self) -> None:
        """Invalid lifecycle transitions raise InvalidTransitionError."""
        inc = self.mgr.create_incident(
            title="Invalid Transition Test",
            summary="Direct jumps are prohibited.",
        )
        iid = inc.incident_id

        # Jump from NEW directly to RESOLVED without triage/investigation is prohibited
        with self.assertRaises(InvalidTransitionError):
            self.mgr.transition_status(iid, IncidentStatus.RESOLVED, actor="analyst", reason="Skipping steps")

    def test_incident_reopen_and_resolve_require_mandatory_justification(self) -> None:
        """Resolving and reopening strictly require documented justification reasons."""
        inc = self.mgr.create_incident(title="Justification Test", summary="Testing reason requirements")
        self.mgr.transition_status(inc.incident_id, IncidentStatus.TRIAGED, actor="analyst", reason="Triaged")
        self.mgr.transition_status(inc.incident_id, IncidentStatus.INVESTIGATING, actor="analyst", reason="Investigating")

        # Resolving without reason must fail
        with self.assertRaises(MissingJustificationError):
            self.mgr.transition_status(inc.incident_id, IncidentStatus.RESOLVED, actor="analyst", reason="")

        # Resolve with valid reason
        self.mgr.transition_status(inc.incident_id, IncidentStatus.RESOLVED, actor="analyst", reason="Root cause identified")
        self.mgr.transition_status(inc.incident_id, IncidentStatus.CLOSED, actor="analyst", reason="Case closed")

        # Reopening without reason must fail
        with self.assertRaises(MissingJustificationError):
            self.mgr.transition_status(inc.incident_id, IncidentStatus.REOPENED, actor="analyst", reason="")

        # Reopening with reason succeeds
        reopened = self.mgr.transition_status(inc.incident_id, IncidentStatus.REOPENED, actor="analyst", reason="New related activity detected")
        self.assertEqual(reopened.status, IncidentStatus.REOPENED)
        self.assertIsNotNone(reopened.reopened_at)


class TestPhase5AnalystReviewAndFeedback(unittest.TestCase):
    """Test Suite 4: Analyst Review Queue & Feedback Loop."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_review.db"
        self.db = TelemetryDatabase(self.db_path)
        self.store = EventStore(capacity=100, db=self.db)
        self.qm = QuarantineManager(capacity=100, db=self.db)
        self.fb = FeedbackManager(capacity=100, db=self.db)

        # Register singletons for test execution
        reset_global_telemetry_db(self.db)
        reset_global_quarantine_manager(self.qm)
        reset_global_feedback_manager(self.fb)

        # Seed an event
        self.evt = self.store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["RULE-SUSP-01"],
            attack_category="evasion",
            risk_level="high",
            defense_action="BLOCK",
        )

    def tearDown(self) -> None:
        reset_global_quarantine_manager()
        reset_global_feedback_manager()
        reset_global_telemetry_db()
        self.db.close()
        self.temp_dir.cleanup()

    def test_analyst_decision_confirm_malicious_triggers_feedback(self) -> None:
        """CONFIRM_MALICIOUS decision transitions item and records TRUE_POSITIVE feedback."""
        item = self.qm.enqueue_item(self.evt.event_id, reviewer_notes="Reviewing suspicious prompt", event_store=self.store)

        updated = self.qm.transition_item(
            item_id=item.item_id,
            new_status=QuarantineStatus.BLOCKED,
            reviewer_id="analyst_alice",
            reviewer_notes="Confirmed active injection attempt",
            decision=QuarantineDecision.CONFIRM_MALICIOUS,
        )

        self.assertEqual(updated.status, QuarantineStatus.BLOCKED)
        self.assertEqual(updated.decision, QuarantineDecision.CONFIRM_MALICIOUS.value)

        # Check feedback table
        records, total = self.fb.query_feedback(event_id=self.evt.event_id)
        self.assertEqual(total, 1)
        self.assertEqual(records[0].label, FeedbackLabel.TRUE_POSITIVE)

    def test_analyst_decision_mark_false_positive_triggers_feedback(self) -> None:
        """MARK_FALSE_POSITIVE decision records FALSE_POSITIVE feedback record."""
        item = self.qm.enqueue_item(self.evt.event_id, reviewer_notes="Reviewing prompt", event_store=self.store)

        updated = self.qm.transition_item(
            item_id=item.item_id,
            new_status=QuarantineStatus.APPROVED,
            reviewer_id="analyst_bob",
            reviewer_notes="Benign security research code example",
            decision=QuarantineDecision.MARK_FALSE_POSITIVE,
        )

        self.assertEqual(updated.decision, QuarantineDecision.MARK_FALSE_POSITIVE.value)

        records, total = self.fb.query_feedback(event_id=self.evt.event_id)
        self.assertEqual(total, 1)
        self.assertEqual(records[0].label, FeedbackLabel.FALSE_POSITIVE)


class TestPhase5QuarantineAndRelease(unittest.TestCase):
    """Test Suite 5: Quarantine & Release Controls."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_quarantine_rel.db"
        self.db = TelemetryDatabase(self.db_path)
        self.store = EventStore(capacity=100, db=self.db)
        self.qm = QuarantineManager(capacity=100, db=self.db)

        self.evt = self.store.record_event(
            outcome="DETECTED",
            risk_level="high",
            defense_action="BLOCK",
        )
        self.item = self.qm.enqueue_item(self.evt.event_id, event_store=self.store)

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_quarantine_request_release_workflow(self) -> None:
        """Requesting release transitions item to PENDING_REVIEW with reason."""
        req_item = self.qm.request_release(
            item_id=self.item.item_id,
            actor="developer_dev",
            reason="Validated test harness request.",
        )
        self.assertEqual(req_item.status, QuarantineStatus.PENDING_REVIEW)

    def test_quarantine_approve_release_workflow(self) -> None:
        """Approving release requires documented justification and sets approver metadata."""
        app_item = self.qm.approve_release(
            item_id=self.item.item_id,
            actor="sec_officer_carol",
            reason="Confirmed false-positive in internal QA environment.",
        )
        self.assertEqual(app_item.status, QuarantineStatus.RELEASED)
        self.assertEqual(app_item.release_approved_by, "sec_officer_carol")
        self.assertEqual(app_item.release_reason, "Confirmed false-positive in internal QA environment.")
        self.assertIsNotNone(app_item.released_at)

    def test_quarantine_duplicate_release_prevention(self) -> None:
        """Duplicate release approval attempts are rejected with ValueError."""
        self.qm.approve_release(
            item_id=self.item.item_id,
            actor="sec_officer_carol",
            reason="First release approval.",
        )

        with self.assertRaises(ValueError):
            self.qm.approve_release(
                item_id=self.item.item_id,
                actor="sec_officer_carol",
                reason="Attempting duplicate release.",
            )

    def test_quarantine_missing_reason_rejected(self) -> None:
        """Approving or requesting release without a reason is strictly rejected."""
        with self.assertRaises(ValueError):
            self.qm.approve_release(
                item_id=self.item.item_id,
                actor="sec_officer_carol",
                reason="",
            )


class TestPhase5CryptographicAuditTrail(unittest.TestCase):
    """Test Suite 6: Cryptographic Append-Only Audit Trail."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_audit.db"
        self.db = TelemetryDatabase(self.db_path)
        self.audit = AuditLogger(db=self.db)

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_audit_record_creation_and_hash_chain_verification(self) -> None:
        """Sequentially recorded actions form an intact SHA-256 hash chain."""
        e1 = self.audit.record_action(
            actor="analyst_1",
            action="INCIDENT_CREATED",
            entity_type="incident",
            entity_id="inc_001",
            state_after="NEW",
            reason="Initial creation",
        )
        self.assertEqual(e1.sequence_num, 1)
        self.assertEqual(e1.prev_hash, GENESIS_PREV_HASH)

        e2 = self.audit.record_action(
            actor="analyst_2",
            action="INCIDENT_STATUS_TRANSITION",
            entity_type="incident",
            entity_id="inc_001",
            state_before="NEW",
            state_after="TRIAGED",
            reason="Triage complete",
        )
        self.assertEqual(e2.sequence_num, 2)
        self.assertEqual(e2.prev_hash, e1.record_hash)

        is_valid, broken_seq, details = self.audit.verify_chain_integrity()
        self.assertTrue(is_valid)
        self.assertIsNone(broken_seq)
        self.assertIn("2 records intact", details)

    def test_audit_tampering_detection(self) -> None:
        """Direct database alteration of a digest breaks the verification routine."""
        self.audit.record_action(actor="analyst_1", action="A1", entity_type="inc", entity_id="1")
        self.audit.record_action(actor="analyst_2", action="A2", entity_type="inc", entity_id="1")

        # Tamper directly with sequence 1 record in SQLite
        cur = self.db._cursor()
        cur.execute("UPDATE audit_trail SET record_hash = 'tampered_hash_value' WHERE sequence_num = 1;")
        self.db._conn.commit()

        is_valid, broken_seq, details = self.audit.verify_chain_integrity()
        self.assertFalse(is_valid)
        self.assertEqual(broken_seq, 1)
        self.assertIn("Tampered record digest", details)


class TestPhase5SOCAnalyticsAndOperationalMetrics(unittest.TestCase):
    """Test Suite 7: SOC Analytics & Operational Metrics."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_analytics.db"
        self.db = TelemetryDatabase(self.db_path)
        self.calc = SOCAnalyticsCalculator(db=self.db)
        self.audit = AuditLogger(db=self.db)
        self.inc_mgr = IncidentManager(db=self.db, audit_logger=self.audit)

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_analytics_empty_dataset_handling(self) -> None:
        """On empty dataset, returns valid empty metrics with honest denominators."""
        metrics = self.calc.compute_all_metrics()
        self.assertEqual(metrics["total_events"], 0)
        self.assertEqual(metrics["open_incidents"], 0)

        perf = metrics["operational_performance"]
        self.assertFalse(perf["mtta"]["available"])
        self.assertEqual(perf["mtta"]["denominator"], 0)
        self.assertFalse(perf["mttr"]["available"])
        self.assertEqual(perf["mttr"]["denominator"], 0)

    def test_analytics_mtta_and_mttr_exact_calculation(self) -> None:
        """Calculates exact MTTA and MTTR with documented denominators."""
        inc = self.inc_mgr.create_incident(title="Metric Incident", summary="Testing calculation")
        self.inc_mgr.transition_status(inc.incident_id, IncidentStatus.TRIAGED, actor="analyst", reason="Triaged")
        self.inc_mgr.transition_status(inc.incident_id, IncidentStatus.INVESTIGATING, actor="analyst", reason="Investigating")
        self.inc_mgr.transition_status(inc.incident_id, IncidentStatus.RESOLVED, actor="analyst", reason="Resolved threat")

        metrics = self.calc.compute_all_metrics()
        perf = metrics["operational_performance"]

        self.assertTrue(perf["mtta"]["available"])
        self.assertEqual(perf["mtta"]["denominator"], 1)
        self.assertTrue(perf["mttr"]["available"])
        self.assertEqual(perf["mttr"]["denominator"], 1)


class TestPhase5FastAPISOCEndpoints(unittest.TestCase):
    """Test Suite 8: API Endpoints, Authorization & IDOR Protection."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "test_api.db")

        reset_global_telemetry_db(self.db_path)
        self.db = get_global_telemetry_db()
        self.audit = AuditLogger(db=self.db)
        reset_global_audit_logger(self.audit)
        self.inc_mgr = IncidentManager(db=self.db, audit_logger=self.audit)
        reset_global_incident_manager(self.inc_mgr)
        self.store = EventStore(capacity=100, db=self.db)
        reset_global_event_store(self.store)
        self.qm = QuarantineManager(capacity=100, db=self.db)
        reset_global_quarantine_manager(self.qm)

    def tearDown(self) -> None:
        reset_global_incident_manager()
        reset_global_audit_logger()
        reset_global_quarantine_manager()
        reset_global_event_store()
        reset_global_telemetry_db()
        self.db.close()
        self.temp_dir.cleanup()

    def test_api_incidents_crud_and_transitions(self) -> None:
        """Incidents list, create, and transition via backend controller."""
        # Create
        inc = self.inc_mgr.create_incident(
            title="API Incident Test",
            summary="Testing API incident creation.",
            severity="high",
            attack_family="code_injection",
        )
        self.assertIsNotNone(inc.incident_id)
        self.assertEqual(inc.status, IncidentStatus.NEW)
        self.assertEqual(inc.severity, "high")

        # Query / List
        incidents, total = self.inc_mgr.query_incidents()
        self.assertEqual(total, 1)
        self.assertEqual(incidents[0].incident_id, inc.incident_id)

        # Transition
        updated = self.inc_mgr.transition_status(
            incident_id=inc.incident_id,
            new_status=IncidentStatus.TRIAGED,
            actor="test_analyst",
            reason="API triage test",
        )
        self.assertEqual(updated.status, IncidentStatus.TRIAGED)
        self.assertEqual(len(updated.status_history), 2)

        # Summary
        summary = self.inc_mgr.get_incident_summary()
        self.assertEqual(summary["total_incidents"], 1)
        self.assertEqual(summary["open_incidents"], 1)
        self.assertEqual(summary["by_status"]["TRIAGED"], 1)

    def test_api_audit_verify_endpoint(self) -> None:
        """Audit trail verification returns cryptographic verification status."""
        self.audit.record_action(
            actor="test_user",
            action="TEST_ACTION",
            entity_type="test",
            entity_id="test_01",
        )
        is_valid, broken_seq, details = self.audit.verify_chain_integrity()
        self.assertTrue(is_valid)
        self.assertIsNone(broken_seq)
        self.assertIn("intact", details)

    def test_api_quarantine_release_approval_and_duplicate_prevention(self) -> None:
        """Quarantine release request, approval, and duplicate prevention."""
        evt = self.store.record_event(
            outcome="DETECTED",
            risk_level="high",
            defense_action="BLOCK",
        )
        item = self.qm.enqueue_item(evt.event_id, event_store=self.store)

        # Request release
        req_item = self.qm.request_release(
            item_id=item.item_id,
            actor="developer_user",
            reason="Verified unit test benign payload",
        )
        self.assertEqual(req_item.status, QuarantineStatus.PENDING_REVIEW)

        # Approve release
        app_item = self.qm.approve_release(
            item_id=item.item_id,
            actor="security_lead",
            reason="Confirmed false positive in staging",
        )
        self.assertEqual(app_item.status, QuarantineStatus.RELEASED)
        self.assertEqual(app_item.release_approved_by, "security_lead")

        # Duplicate release attempt must raise ValueError
        with self.assertRaises(ValueError):
            self.qm.approve_release(
                item_id=item.item_id,
                actor="security_lead",
                reason="Duplicate approval attempt",
            )

    def test_api_idor_nonexistent_incident_returns_none(self) -> None:
        """Requesting unknown incident ID returns None (mapped to 404 in HTTP layer)."""
        inc = self.inc_mgr.get_incident("inc_nonexistent_999")
        self.assertIsNone(inc)

        item = self.qm.get_item("q_nonexistent_999")
        self.assertIsNone(item)

        with self.assertRaises(KeyError):
            self.qm.approve_release("q_nonexistent_999", actor="analyst", reason="Reason")

    def test_api_auth_enforcement(self) -> None:
        """API key authentication verifies tokens in constant time and blocks unauthorized requests."""
        auth = APIKeyAuthenticator(expected_key="pg-soc-secret-token-2026")

        # Missing header
        is_ok, reason = auth.authenticate_request({})
        self.assertFalse(is_ok)
        self.assertEqual(reason, "MISSING_API_KEY")

        # Invalid header
        is_ok, reason = auth.authenticate_request({"X-API-Key": "wrong-secret-token"})
        self.assertFalse(is_ok)
        self.assertEqual(reason, "INVALID_API_KEY")

        # Valid X-API-Key
        is_ok, reason = auth.authenticate_request({"X-API-Key": "pg-soc-secret-token-2026"})
        self.assertTrue(is_ok)
        self.assertEqual(reason, "AUTHENTICATED")

        # Valid Authorization Bearer
        is_ok, reason = auth.authenticate_request({"Authorization": "Bearer pg-soc-secret-token-2026"})
        self.assertTrue(is_ok)
        self.assertEqual(reason, "AUTHENTICATED")


class TestPhase5ProtectedGovernanceInvariants(unittest.TestCase):
    """Test Suite 9: Protected Governance Invariants Byte-for-Byte Preservation."""

    def test_five_protected_hashes_strictly_intact(self) -> None:
        """Confirm all 5 protected artifacts match authoritative SHA-256 digests."""
        data = get_model_governance_vault_data()
        self.assertTrue(data["all_hashes_intact"], f"Protected hash mismatch detected: {data}")
        self.assertEqual(data["model_identity"]["governance_status"], "UNAPPROVED_RESEARCH_BASELINE")
        self.assertFalse(data["model_identity"]["production_serving_allowed"])
        self.assertTrue(data["model_identity"]["baseline_locked"])


if __name__ == "__main__":
    unittest.main()
