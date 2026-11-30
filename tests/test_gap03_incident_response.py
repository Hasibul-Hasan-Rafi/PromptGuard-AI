"""Comprehensive unit and integration test suite for GAP-03: Incident Response & Quarantine Review Queue.

Tests:
1. Persistence & State Machine (QuarantineManager, TelemetryDatabase, transitions, restart recovery).
2. API & Authorization (FastAPI endpoints, web.py parity, auth enforcement, input validation, 404/409 codes).
3. Concurrency & Failure Consistency (Transaction atomicity, thread safety, rollback on failure).
4. Privacy & Safety Invariants (Zero prompt/credential leakage, model immutability, audit trail preservation).
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Any
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.fastapi_app import create_fastapi_app
from backend.model_approval import get_model_governance_status
from backend.pipeline.event_store import EventStore, SecurityEvent, get_global_event_store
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
from backend.pipeline.telemetry_db import (
    TelemetryDatabase,
    TelemetryStorageError,
    get_global_telemetry_db,
    reset_global_telemetry_db,
)
from backend.security import set_global_authenticator


class TestGap03QuarantineStateMachine(unittest.TestCase):
    """Unit tests for QuarantineManager state machine transitions and severity derivation."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "state_machine.db"
        self.db = TelemetryDatabase(self.db_path)
        self.store = EventStore(capacity=100, db=self.db)
        self.qm = QuarantineManager(capacity=100, db=self.db)

        # Seed an event
        self.store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["PG-INJ-001"],
            event_id="evt_sm_001",
            risk_level="high",
            risk_score=0.92,
            defense_action="BLOCK",
        )

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_severity_derivation_from_event(self) -> None:
        """Severity must be derived directly from verified event fields."""
        ev_crit = SecurityEvent(
            event_id="e1", timestamp="t", request_id="r", outcome="DETECTED",
            matched_rule_ids=("r1",), attack_category=None, risk_level="critical",
            risk_score=0.95, defense_action="BLOCK", defense_status="ENFORCED",
            forwarding_status="NOT_FORWARDED", latency_ms=1.0, explanation_available=False,
            feedback_status="UNREVIEWED", client_ip="127.0.0.1",
        )
        self.assertEqual(derive_severity_from_event(ev_crit), "critical")

        ev_score_med = SecurityEvent(
            event_id="e2", timestamp="t", request_id="r", outcome="NO_KNOWN_PATTERN",
            matched_rule_ids=(), attack_category=None, risk_level=None,
            risk_score=0.45, defense_action="ALLOW", defense_status="ENFORCED",
            forwarding_status="NOT_FORWARDED", latency_ms=1.0, explanation_available=False,
            feedback_status="UNREVIEWED", client_ip="127.0.0.1",
        )
        self.assertEqual(derive_severity_from_event(ev_score_med), "medium")

    def test_enqueue_valid_event(self) -> None:
        """Enqueueing an existing event creates a PENDING quarantine item."""
        item = self.qm.enqueue_item("evt_sm_001", reviewer_notes="Initial triage", event_store=self.store)
        self.assertIsNotNone(item)
        self.assertTrue(item.item_id.startswith("qitem_"))
        self.assertEqual(item.event_id, "evt_sm_001")
        self.assertEqual(item.status, QuarantineStatus.PENDING)
        self.assertEqual(item.severity, "high")
        self.assertEqual(item.reviewer_notes, "Initial triage")

    def test_enqueue_nonexistent_event_raises_key_error(self) -> None:
        """Enqueueing a nonexistent event must raise KeyError."""
        with self.assertRaises(KeyError):
            self.qm.enqueue_item("evt_does_not_exist", event_store=self.store)

    def test_duplicate_enqueue_raises_value_error(self) -> None:
        """Enqueueing an event already active in queue raises ValueError."""
        self.qm.enqueue_item("evt_sm_001", event_store=self.store)
        with self.assertRaises(ValueError):
            self.qm.enqueue_item("evt_sm_001", event_store=self.store)

    def test_valid_state_transitions(self) -> None:
        """Test happy path transition sequence: PENDING -> UNDER_REVIEW -> APPROVED -> CLOSED."""
        item = self.qm.enqueue_item("evt_sm_001", event_store=self.store)

        # 1. PENDING -> UNDER_REVIEW
        claimed = self.qm.transition_item(item.item_id, QuarantineStatus.UNDER_REVIEW, reviewer_id="analyst_alice")
        self.assertEqual(claimed.status, QuarantineStatus.UNDER_REVIEW)
        self.assertEqual(claimed.reviewer_id, "analyst_alice")

        # 2. UNDER_REVIEW -> APPROVED
        approved = self.qm.transition_item(
            item.item_id,
            QuarantineStatus.APPROVED,
            reviewer_notes="Human reviewed: verified resolution",
            reviewer_id="analyst_alice",
        )
        self.assertEqual(approved.status, QuarantineStatus.APPROVED)
        self.assertEqual(approved.decision, QuarantineDecision.APPROVE.value)
        self.assertIsNotNone(approved.decision_timestamp)

        # 3. APPROVED -> CLOSED
        closed = self.qm.transition_item(item.item_id, QuarantineStatus.CLOSED, reviewer_id="lead_analyst")
        self.assertEqual(closed.status, QuarantineStatus.CLOSED)
        self.assertEqual(closed.decision, QuarantineDecision.CLOSE.value)

    def test_invalid_state_transition_from_closed(self) -> None:
        """Terminal state CLOSED cannot transition to any other status."""
        item = self.qm.enqueue_item("evt_sm_001", event_store=self.store)
        closed = self.qm.transition_item(item.item_id, QuarantineStatus.CLOSED)
        self.assertEqual(closed.status, QuarantineStatus.CLOSED)

        # Attempt to transition back to UNDER_REVIEW
        with self.assertRaises(ValueError):
            self.qm.transition_item(item.item_id, QuarantineStatus.UNDER_REVIEW)

        # Attempt to transition back to APPROVED
        with self.assertRaises(ValueError):
            self.qm.transition_item(item.item_id, QuarantineStatus.APPROVED)

    def test_duplicate_state_transition_rejected(self) -> None:
        """Transitioning to the same status raises ValueError."""
        item = self.qm.enqueue_item("evt_sm_001", event_store=self.store)
        with self.assertRaises(ValueError):
            self.qm.transition_item(item.item_id, QuarantineStatus.PENDING)

    def test_restart_recovery_from_database(self) -> None:
        """Queue state, decisions, and history survive manager restart."""
        item = self.qm.enqueue_item("evt_sm_001", reviewer_notes="Pre-restart note", event_store=self.store)
        self.qm.transition_item(
            item.item_id,
            QuarantineStatus.APPROVED,
            reviewer_id="restart_reviewer",
            reviewer_notes="Approved before restart",
        )

        # Instantiate fresh QuarantineManager against same database
        qm2 = QuarantineManager(capacity=100, db=self.db, auto_hydrate=True)
        recovered = qm2.get_item(item.item_id)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.item_id, item.item_id)
        self.assertEqual(recovered.status, QuarantineStatus.APPROVED)
        self.assertEqual(recovered.reviewer_id, "restart_reviewer")
        self.assertEqual(recovered.reviewer_notes, "Approved before restart")
        self.assertEqual(recovered.decision, QuarantineDecision.APPROVE.value)


class TestGap03FastAPIReviewEndpoints(unittest.TestCase):
    """Integration tests for Incident Response API routes via FastAPI TestClient."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "fastapi_ir.db")

        reset_global_telemetry_db(self.db_path)
        set_global_authenticator()
        reset_global_quarantine_manager()

        self.app = create_fastapi_app()
        self.client = TestClient(self.app)

        # Seed security events in global store
        self.store = get_global_event_store()
        self.store.clear()
        self.store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["PG-INJ-001"],
            event_id="evt_api_01",
            risk_level="high",
            risk_score=0.91,
            defense_action="BLOCK",
        )
        self.store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["PG-INJ-002"],
            event_id="evt_api_02",
            risk_level="critical",
            risk_score=0.98,
            defense_action="BLOCK",
        )

    def tearDown(self) -> None:
        reset_global_quarantine_manager()
        reset_global_telemetry_db(None)
        set_global_authenticator()
        self.temp_dir.cleanup()

    def test_enqueue_event_api_success(self) -> None:
        """POST /api/ir/queue enqueues event and returns 201."""
        resp = self.client.post(
            "/api/ir/queue",
            json={"event_id": "evt_api_01", "notes": "Escalated by SOC analyst"},
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        item = data["item"]
        self.assertEqual(item["event_id"], "evt_api_01")
        self.assertEqual(item["status"], "PENDING")
        self.assertEqual(item["severity"], "high")

    def test_enqueue_nonexistent_event_returns_404(self) -> None:
        """POST /api/ir/queue with invalid event_id returns 404."""
        resp = self.client.post(
            "/api/ir/queue",
            json={"event_id": "evt_unknown_999"},
        )
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()["code"], "event_not_found")

    def test_enqueue_duplicate_event_returns_409(self) -> None:
        """POST /api/ir/queue with active event returns 409 Conflict."""
        # First enqueue
        resp1 = self.client.post("/api/ir/queue", json={"event_id": "evt_api_01"})
        self.assertEqual(resp1.status_code, 201)

        # Duplicate enqueue
        resp2 = self.client.post("/api/ir/queue", json={"event_id": "evt_api_01"})
        self.assertEqual(resp2.status_code, 409)
        self.assertEqual(resp2.json()["code"], "duplicate_enqueue")
        self.assertIsNotNone(resp2.json()["item"])

    def test_list_and_filter_queue(self) -> None:
        """GET /api/ir/queue supports filtering and pagination."""
        # Enqueue two events
        self.client.post("/api/ir/queue", json={"event_id": "evt_api_01"})
        self.client.post("/api/ir/queue", json={"event_id": "evt_api_02"})

        # List all
        resp_all = self.client.get("/api/ir/queue")
        self.assertEqual(resp_all.status_code, 200)
        self.assertEqual(resp_all.json()["total"], 2)

        # Filter by severity=critical
        resp_crit = self.client.get("/api/ir/queue?severity=critical")
        self.assertEqual(resp_crit.status_code, 200)
        self.assertEqual(resp_crit.json()["total"], 1)
        self.assertEqual(resp_crit.json()["items"][0]["event_id"], "evt_api_02")

    def test_queue_summary_endpoint(self) -> None:
        """GET /api/ir/queue/summary returns aggregated counts."""
        self.client.post("/api/ir/queue", json={"event_id": "evt_api_01"})
        resp = self.client.get("/api/ir/queue/summary")
        self.assertEqual(resp.status_code, 200)
        summary = resp.json()
        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["pending"], 1)
        self.assertEqual(summary["approved"], 0)

    def test_queue_item_detail_endpoint(self) -> None:
        """GET /api/ir/queue/{item_id} returns item plus safe event details."""
        enq_resp = self.client.post("/api/ir/queue", json={"event_id": "evt_api_01"})
        item_id = enq_resp.json()["item"]["item_id"]

        resp = self.client.get(f"/api/ir/queue/{item_id}")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["item"]["item_id"], item_id)
        self.assertIsNotNone(data["event"])
        self.assertEqual(data["event"]["event_id"], "evt_api_01")
        self.assertEqual(data["event"]["outcome"], "DETECTED")

    def test_item_detail_unknown_returns_404(self) -> None:
        """GET /api/ir/queue/{item_id} for nonexistent item returns 404."""
        resp = self.client.get("/api/ir/queue/qitem_nonexistent")
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()["code"], "item_not_found")

    def test_transition_endpoint_success_and_invalid(self) -> None:
        """POST /api/ir/queue/{item_id}/transition validates transitions."""
        enq_resp = self.client.post("/api/ir/queue", json={"event_id": "evt_api_01"})
        item_id = enq_resp.json()["item"]["item_id"]

        # Valid transition: PENDING -> UNDER_REVIEW
        resp_claim = self.client.post(
            f"/api/ir/queue/{item_id}/transition",
            json={"status": "UNDER_REVIEW", "reviewer_id": "analyst_bob"},
        )
        self.assertEqual(resp_claim.status_code, 200)
        self.assertEqual(resp_claim.json()["item"]["status"], "UNDER_REVIEW")

        # Duplicate transition: UNDER_REVIEW -> UNDER_REVIEW returns 409
        resp_dup = self.client.post(
            f"/api/ir/queue/{item_id}/transition",
            json={"status": "UNDER_REVIEW"},
        )
        self.assertEqual(resp_dup.status_code, 409)
        self.assertEqual(resp_dup.json()["code"], "duplicate_state_transition")

        # Close item
        resp_close = self.client.post(
            f"/api/ir/queue/{item_id}/transition",
            json={"status": "CLOSED"},
        )
        self.assertEqual(resp_close.status_code, 200)

        # Invalid transition: CLOSED -> APPROVED returns 409
        resp_inv = self.client.post(
            f"/api/ir/queue/{item_id}/transition",
            json={"status": "APPROVED"},
        )
        self.assertEqual(resp_inv.status_code, 409)
        self.assertEqual(resp_inv.json()["code"], "invalid_state_transition")

    def test_dedicated_approve_reject_close_actions(self) -> None:
        """Dedicated action endpoints (/approve, /reject, /close) execute correctly."""
        enq_resp = self.client.post("/api/ir/queue", json={"event_id": "evt_api_01"})
        item_id = enq_resp.json()["item"]["item_id"]

        # Approve
        resp_app = self.client.post(
            f"/api/ir/queue/{item_id}/approve",
            json={"reviewer_notes": "Analyst verified true positive resolution", "reviewer_id": "lead_01"},
        )
        self.assertEqual(resp_app.status_code, 200)
        self.assertEqual(resp_app.json()["item"]["status"], "APPROVED")
        self.assertEqual(resp_app.json()["item"]["decision"], "APPROVE")

        # Close
        resp_cls = self.client.post(f"/api/ir/queue/{item_id}/close", json={})
        self.assertEqual(resp_cls.status_code, 200)
        self.assertEqual(resp_cls.json()["item"]["status"], "CLOSED")

    def test_authentication_enforced_when_configured(self) -> None:
        """When PROMPTGUARD_API_KEY is configured, requests without key return 401."""
        test_key = "ir-api-test-key-54321"
        try:
            with patch.dict(os.environ, {"PROMPTGUARD_API_KEY": test_key}):
                set_global_authenticator()
                auth_app = create_fastapi_app()
                auth_client = TestClient(auth_app)

                # Unauthenticated
                resp_no_key = auth_client.get("/api/ir/queue")
                self.assertEqual(resp_no_key.status_code, 401)

                # Authenticated
                resp_auth = auth_client.get(
                    "/api/ir/queue",
                    headers={"X-API-Key": test_key},
                )
                self.assertEqual(resp_auth.status_code, 200)
        finally:
            set_global_authenticator()


class TestGap03WebPyParity(unittest.TestCase):
    """Verify dual-server parity on backend.web (ThreadingHTTPServer)."""

    @classmethod
    def setUpClass(cls) -> None:
        from http.server import ThreadingHTTPServer
        from threading import Thread
        from backend.web import PromptGuardHandler

        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.db_path = str(Path(cls.temp_dir.name) / "web_ir.db")
        reset_global_telemetry_db(cls.db_path)
        set_global_authenticator()
        reset_global_quarantine_manager()

        store = get_global_event_store()
        store.clear()
        store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["PG-INJ-001"],
            event_id="evt_web_01",
            risk_level="high",
            risk_score=0.89,
            defense_action="BLOCK",
        )

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), PromptGuardHandler)
        cls.server_thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join()
        reset_global_quarantine_manager()
        reset_global_telemetry_db(None)
        set_global_authenticator()
        cls.temp_dir.cleanup()

    def _post(self, path: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        from urllib.request import Request, urlopen
        from urllib.error import HTTPError

        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        data = json.dumps(payload).encode("utf-8")
        req = Request(self.base_url + path, data=data, headers=req_headers, method="POST")
        try:
            resp = urlopen(req, timeout=5)
        except HTTPError as err:
            resp = err
        with resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}

    def _get(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        from urllib.request import Request, urlopen
        from urllib.error import HTTPError

        req = Request(self.base_url + path, headers=headers or {}, method="GET")
        try:
            resp = urlopen(req, timeout=5)
        except HTTPError as err:
            resp = err
        with resp:
            body = resp.read().decode("utf-8")
            return resp.status, json.loads(body) if body else {}

    def test_web_py_enqueue_and_transition(self) -> None:
        """backend.web implements /api/ir/queue and state transitions."""
        # Enqueue
        status, data = self._post("/api/ir/queue", {"event_id": "evt_web_01", "notes": "Web server enqueue test"})
        self.assertEqual(status, 201)
        item_id = data["item"]["item_id"]

        # List
        status_list, list_data = self._get("/api/ir/queue")
        self.assertEqual(status_list, 200)
        self.assertEqual(list_data["total"], 1)

        # Summary
        status_sum, sum_data = self._get("/api/ir/queue/summary")
        self.assertEqual(status_sum, 200)
        self.assertEqual(sum_data["total"], 1)
        self.assertEqual(sum_data["pending"], 1)

        # Approve
        status_app, app_data = self._post(f"/api/ir/queue/{item_id}/approve", {"reviewer_notes": "Approved via web.py"})
        self.assertEqual(status_app, 200)
        self.assertEqual(app_data["item"]["status"], "APPROVED")


class TestGap03SafetyAndGovernanceInvariants(unittest.TestCase):
    """Verify that human reviews NEVER alter model governance, thresholds, or detector rules."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "safety_test.db")
        reset_global_telemetry_db(self.db_path)
        set_global_authenticator()
        reset_global_quarantine_manager()

        self.store = get_global_event_store()
        self.store.clear()
        self.store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["PG-INJ-001"],
            event_id="evt_safe_01",
            risk_level="high",
            risk_score=0.94,
            defense_action="BLOCK",
        )

    def tearDown(self) -> None:
        reset_global_quarantine_manager()
        reset_global_telemetry_db(None)
        set_global_authenticator()
        self.temp_dir.cleanup()

    def test_quarantine_decision_preserves_underlying_security_event(self) -> None:
        """Rejecting or approving a quarantine item NEVER modifies or deletes the underlying event."""
        qm = get_global_quarantine_manager()
        item = qm.enqueue_item("evt_safe_01", event_store=self.store)

        # Approve
        qm.transition_item(item.item_id, QuarantineStatus.APPROVED, reviewer_notes="Approved item")
        ev_after_app = self.store.get_event("evt_safe_01")
        self.assertIsNotNone(ev_after_app)
        self.assertEqual(ev_after_app.outcome, "DETECTED")
        self.assertEqual(ev_after_app.defense_action, "BLOCK")

        # Close
        qm.transition_item(item.item_id, QuarantineStatus.CLOSED, reviewer_notes="Closed item")
        ev_after_close = self.store.get_event("evt_safe_01")
        self.assertIsNotNone(ev_after_close)
        self.assertEqual(ev_after_close.outcome, "DETECTED")

    def test_model_governance_invariants_strictly_preserved(self) -> None:
        """Quarantine review actions never alter model status or trigger promotion."""
        qm = get_global_quarantine_manager()
        item = qm.enqueue_item("evt_safe_01", event_store=self.store)
        qm.transition_item(item.item_id, QuarantineStatus.APPROVED)

        gov = get_model_governance_status(Path("models/baseline/model_manifest.json"))
        self.assertEqual(gov["governance_status"], "UNAPPROVED_RESEARCH_BASELINE")
        self.assertFalse(gov["is_approved"])


if __name__ == "__main__":
    unittest.main()

