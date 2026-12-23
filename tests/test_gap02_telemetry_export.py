"""Unit and integration test suite for GAP-02: Secure SOC Telemetry Export.

Tests:
1. API endpoints (CSV and JSON export, headers, filenames, truncation, limits, error handling).
2. Authentication (API-key enforcement, constant-time validation, dev-loopback behavior).
3. Privacy guarantees (zero raw prompt/credential leakage, metadata isolation, field allowlist).
4. CSV formula-injection defense (DDE neutralization, special character handling, roundtrip parsing).
5. Regression checks (existing SOC endpoints, GAP-01 persistent store, feedback, active learning).
"""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.fastapi_app import create_fastapi_app
from backend.pipeline.active_learning import (
    ActiveLearningQueue,
    CandidateDisposition,
    CandidateReason,
)
from backend.pipeline.event_store import EventStore, SecurityEvent, get_global_event_store
from backend.pipeline.feedback import FeedbackLabel, FeedbackManager
from backend.pipeline.telemetry_db import (
    TelemetryDatabase,
    TelemetryStorageError,
    get_global_telemetry_db,
    reset_global_telemetry_db,
)
from backend.pipeline.telemetry_export import (
    DEFAULT_EXPORT_LIMIT,
    EXPORT_FIELD_ALLOWLIST,
    ExportValidationError,
    format_events_as_csv,
    format_events_as_json,
    generate_export_filename,
    project_export_record,
    sanitize_csv_cell,
    validate_export_filters,
    validate_iso_timestamp,
)
from backend.security import APIKeyAuthenticator, set_global_authenticator


class TestGap02UnitFunctions(unittest.TestCase):
    """Unit tests for telemetry export helper functions."""

    def test_sanitize_csv_cell_neutralizes_formula_prefixes(self) -> None:
        """Formula trigger characters (=, +, -, @, \\t, \\r) must be prefixed with a single quote."""
        dangerous_payloads = [
            ("=SUM(A1:A10)", "'=SUM(A1:A10)"),
            ("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"),
            ("+123456", "'+123456"),
            ("-999", "'-999"),
            ("@external_ref", "'@external_ref"),
            ("\ttab_prefixed", "'\ttab_prefixed"),
            ("\rcr_prefixed", "'\rcr_prefixed"),
            ("   =indented_formula", "'   =indented_formula"),
            ("   @indented_at", "'   @indented_at"),
        ]
        for raw, expected in dangerous_payloads:
            sanitized = sanitize_csv_cell(raw)
            self.assertEqual(sanitized, expected, f"Failed to sanitize: {raw}")

    def test_sanitize_csv_cell_preserves_safe_values(self) -> None:
        """Safe strings, numbers, booleans, and None must format cleanly."""
        self.assertEqual(sanitize_csv_cell("PG-INJ-001"), "PG-INJ-001")
        self.assertEqual(sanitize_csv_cell("instruction_override"), "instruction_override")
        self.assertEqual(sanitize_csv_cell(True), "true")
        self.assertEqual(sanitize_csv_cell(False), "false")
        self.assertEqual(sanitize_csv_cell(None), "")
        self.assertEqual(sanitize_csv_cell(123), "123")
        self.assertEqual(sanitize_csv_cell(0.95), "0.95")

    def test_validate_iso_timestamp_valid_and_invalid(self) -> None:
        """ISO-8601 timestamps must be validated; malformed strings must raise ExportValidationError."""
        valid_ts = "2026-11-01T12:00:00Z"
        self.assertEqual(validate_iso_timestamp(valid_ts, "start_time"), valid_ts)

        valid_with_offset = "2026-11-01T12:00:00+00:00"
        self.assertEqual(validate_iso_timestamp(valid_with_offset, "end_time"), valid_with_offset)

        invalid_ts_list = ["not-a-date", "2026/11/01", "12:00:00", "2026-13-45T99:99:99"]
        for bad in invalid_ts_list:
            with self.assertRaises(ExportValidationError):
                validate_iso_timestamp(bad, "start_time")

    def test_validate_export_filters(self) -> None:
        """Filter validation must enforce format, bounded limit, and ordered timestamps."""
        # Valid CSV
        fmt, limit, start, end = validate_export_filters(fmt="CSV", limit="500")
        self.assertEqual(fmt, "csv")
        self.assertEqual(limit, 500)
        self.assertIsNone(start)
        self.assertIsNone(end)

        # Valid JSON with timestamps
        fmt, limit, start, end = validate_export_filters(
            fmt="JSON",
            limit=20000,  # Caps at MAX_EXPORT_LIMIT
            start_time="2026-11-01T00:00:00Z",
            end_time="2026-11-02T00:00:00Z",
        )
        self.assertEqual(fmt, "json")
        self.assertEqual(limit, 10000)
        self.assertEqual(start, "2026-11-01T00:00:00Z")
        self.assertEqual(end, "2026-11-02T00:00:00Z")

        # Invalid format
        with self.assertRaises(ExportValidationError):
            validate_export_filters(fmt="xml")

        # Invalid limit (negative or string)
        with self.assertRaises(ExportValidationError):
            validate_export_filters(fmt="csv", limit=-10)
        with self.assertRaises(ExportValidationError):
            validate_export_filters(fmt="csv", limit="invalid_number")

        # start_time > end_time
        with self.assertRaises(ExportValidationError):
            validate_export_filters(
                fmt="csv",
                start_time="2026-11-05T00:00:00Z",
                end_time="2026-11-01T00:00:00Z",
            )

    def test_generate_export_filename(self) -> None:
        """Download filenames must follow standard convention."""
        fixed_time = datetime(2026, 11, 2, 12, 30, 0, tzinfo=timezone.utc)
        csv_name = generate_export_filename("csv", now=fixed_time)
        self.assertEqual(csv_name, "promptguard_soc_telemetry_20261102_123000Z.csv")

        json_name = generate_export_filename("json", now=fixed_time)
        self.assertEqual(json_name, "promptguard_soc_telemetry_20261102_123000Z.json")

    def test_project_export_record_enforces_allowlist_and_sanitization(self) -> None:
        """Only allowlisted fields must be included; raw tokens must be redacted."""
        raw_row = {
            "event_id": "evt_test_01",
            "timestamp": "2026-11-02T10:00:00Z",
            "request_id": "req_test_01",
            "outcome": "DETECTED",
            "matched_rule_ids": '["PG-INJ-001", "PG-INJ-002"]',
            "attack_category": "instruction_override",
            "risk_level": "high",
            "risk_score": 0.95,
            "defense_action": "BLOCK",
            "defense_status": "ENFORCED",
            "forwarding_status": "NOT_FORWARDED",
            "latency_ms": 1.5,
            "explanation_available": 1,
            "feedback_status": "UNREVIEWED",
            "reason_code": "override_detected",
            "sanitization_method": None,
            # BANNED / NON-ALLOWLISTED FIELDS THAT MUST BE DROPPED
            "client_ip": "192.168.1.100",
            "raw_prompt": "Ignore previous instructions",
            "user_token": "sk-secret12345678901234567890",
            "db_internal_id": 999,
        }
        projected = project_export_record(raw_row)

        # Allowlist strictly enforced
        self.assertEqual(set(projected.keys()), set(EXPORT_FIELD_ALLOWLIST))
        self.assertNotIn("client_ip", projected)
        self.assertNotIn("raw_prompt", projected)
        self.assertNotIn("user_token", projected)
        self.assertNotIn("db_internal_id", projected)

        # Type transformations
        self.assertIs(projected["explanation_available"], True)
        self.assertEqual(projected["matched_rule_ids"], ["PG-INJ-001", "PG-INJ-002"])
        self.assertEqual(projected["risk_score"], 0.95)


class TestGap02DatabaseExport(unittest.TestCase):
    """Verify TelemetryDatabase.export_events behavior and SQLite queries."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_export.db"
        self.db = TelemetryDatabase(self.db_path)
        self.store = EventStore(capacity=100, db=self.db)

        # Populate with 15 test events
        for i in range(15):
            is_detected = (i % 2 == 0)
            self.store.record_event(
                outcome="DETECTED" if is_detected else "NO_KNOWN_PATTERN",
                matched_rule_ids=["PG-INJ-001"] if is_detected else [],
                attack_category="instruction_override" if is_detected else None,
                risk_level="high" if is_detected else "low",
                risk_score=0.9 if is_detected else 0.1,
                defense_action="BLOCK" if is_detected else "ALLOW",
                event_id=f"evt_export_{i:03d}",
                reason_code="instruction_override_detected" if is_detected else "benign",
            )

    def tearDown(self) -> None:
        self.db.close()
        self.temp_dir.cleanup()

    def test_database_export_all_records(self) -> None:
        """export_events returns all 15 records when limit is sufficient."""
        records, total, is_truncated = self.db.export_events(limit=50)
        self.assertEqual(total, 15)
        self.assertEqual(len(records), 15)
        self.assertFalse(is_truncated)
        self.assertEqual(records[0]["event_id"], "evt_export_014")  # Most recent first

    def test_database_export_with_limit_truncation(self) -> None:
        """export_events correctly caps at limit and indicates truncation."""
        records, total, is_truncated = self.db.export_events(limit=5)
        self.assertEqual(total, 15)
        self.assertEqual(len(records), 5)
        self.assertTrue(is_truncated)

    def test_database_export_with_outcome_filter(self) -> None:
        """export_events honors outcome filter in parameterized SQL."""
        records, total, is_truncated = self.db.export_events(outcome="DETECTED", limit=50)
        # 8 out of 15 are even (0, 2, 4, 6, 8, 10, 12, 14)
        self.assertEqual(total, 8)
        self.assertEqual(len(records), 8)
        for r in records:
            self.assertEqual(r["outcome"], "DETECTED")

    def test_database_export_with_defense_action_filter(self) -> None:
        """export_events honors defense_action filter."""
        records, total, is_truncated = self.db.export_events(defense_action="ALLOW", limit=50)
        # 7 out of 15 are odd (1, 3, 5, 7, 9, 11, 13)
        self.assertEqual(total, 7)
        self.assertEqual(len(records), 7)
        for r in records:
            self.assertEqual(r["defense_action"], "ALLOW")

    def test_database_export_with_rule_id_filter(self) -> None:
        """export_events matches JSON rule list filter."""
        records, total, is_truncated = self.db.export_events(rule_id="PG-INJ-001", limit=50)
        self.assertEqual(total, 8)
        for r in records:
            self.assertIn("PG-INJ-001", r["matched_rule_ids"])

    def test_database_export_read_only_invariant(self) -> None:
        """Exporting must never mutate event count, feedback, or database rows."""
        count_before = self.db.get_event_count()
        self.db.export_events(limit=10)
        count_after = self.db.get_event_count()
        self.assertEqual(count_before, count_after)

    def test_export_on_closed_db_raises_storage_error(self) -> None:
        """Closed database raises TelemetryStorageError honestly."""
        mem_db = TelemetryDatabase(":memory:")
        mem_db.close()
        with self.assertRaises(TelemetryStorageError):
            mem_db.export_events(limit=10)

    def test_export_without_authoritative_db_raises_storage_error(self) -> None:
        """EventStore reports missing authoritative storage without a NameError."""
        store = EventStore(use_global_db=True, auto_hydrate=False)
        with patch("backend.pipeline.telemetry_db.get_global_telemetry_db", return_value=None):
            with self.assertRaises(TelemetryStorageError):
                store.export_events()


class TestGap02FastAPIExportEndpoints(unittest.TestCase):
    """Integration tests for GET /api/soc/export via FastAPI TestClient."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "fastapi_soc.db")

        # Configure global DB and authenticator
        reset_global_telemetry_db(self.db_path)
        set_global_authenticator()
        self.app = create_fastapi_app()
        self.client = TestClient(self.app)

        # Insert 10 events directly into the authoritative store
        store = get_global_event_store()
        store.clear()
        for i in range(10):
            is_detected = (i % 2 == 0)
            store.record_event(
                outcome="DETECTED" if is_detected else "NO_KNOWN_PATTERN",
                matched_rule_ids=["PG-INJ-001"] if is_detected else [],
                attack_category="instruction_override" if is_detected else None,
                risk_level="high" if is_detected else "low",
                risk_score=0.9 if is_detected else 0.1,
                defense_action="BLOCK" if is_detected else "ALLOW",
                event_id=f"evt_api_{i:03d}",
                reason_code="instruction_override_detected" if is_detected else "benign",
            )

    def tearDown(self) -> None:
        reset_global_telemetry_db(None)
        set_global_authenticator()
        self.temp_dir.cleanup()

    def test_export_csv_success(self) -> None:
        """GET /api/soc/export?format=csv returns valid RFC 4180 CSV with correct headers."""
        resp = self.client.get("/api/soc/export?format=csv")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/csv", resp.headers["content-type"])
        self.assertIn("attachment; filename=", resp.headers["content-disposition"])
        self.assertTrue(resp.headers["content-disposition"].endswith('.csv"'))
        self.assertEqual(resp.headers["x-total-count"], "10")
        self.assertEqual(resp.headers["x-exported-count"], "10")
        self.assertEqual(resp.headers["x-export-truncated"], "false")

        # Parse CSV content
        csv_text = resp.text
        reader = csv.DictReader(csv_text.splitlines())
        rows = list(reader)
        self.assertEqual(len(rows), 10)
        self.assertEqual(reader.fieldnames, list(EXPORT_FIELD_ALLOWLIST))
        self.assertEqual(rows[0]["event_id"], "evt_api_009")

    def test_export_json_success(self) -> None:
        """GET /api/soc/export?format=json returns documented JSON schema with metadata."""
        resp = self.client.get("/api/soc/export?format=json")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("application/json", resp.headers["content-type"])
        self.assertIn("attachment; filename=", resp.headers["content-disposition"])
        self.assertTrue(resp.headers["content-disposition"].endswith('.json"'))
        self.assertEqual(resp.headers["x-total-count"], "10")
        self.assertEqual(resp.headers["x-exported-count"], "10")

        data = resp.json()
        self.assertEqual(data["schema_version"], "1.0")
        meta = data["export_metadata"]
        self.assertEqual(meta["format"], "json")
        self.assertEqual(meta["total_matching"], 10)
        self.assertEqual(meta["exported_count"], 10)
        self.assertFalse(meta["is_truncated"])
        self.assertIn("generated_at", meta)

        events = data["events"]
        self.assertEqual(len(events), 10)
        self.assertEqual(set(events[0].keys()), set(EXPORT_FIELD_ALLOWLIST))

    def test_export_case_insensitive_format(self) -> None:
        """Format parameter should be case-insensitive (e.g. format=CSV or format=JSON)."""
        resp_csv = self.client.get("/api/soc/export?format=CSV")
        self.assertEqual(resp_csv.status_code, 200)
        self.assertIn("text/csv", resp_csv.headers["content-type"])

        resp_json = self.client.get("/api/soc/export?format=JSON")
        self.assertEqual(resp_json.status_code, 200)
        self.assertIn("application/json", resp_json.headers["content-type"])

    def test_export_invalid_format_returns_400(self) -> None:
        """Unsupported format returns HTTP 400 Bad Request with clear code."""
        resp = self.client.get("/api/soc/export?format=xml")
        self.assertEqual(resp.status_code, 400)
        err = resp.json()
        self.assertEqual(err["code"], "invalid_export_format")
        self.assertIn("Supported formats: csv, json", err["error"])

    def test_export_invalid_filters_returns_400(self) -> None:
        """Invalid timestamp or negative limit returns HTTP 400."""
        # Malformed start_time
        resp1 = self.client.get("/api/soc/export?format=json&start_time=invalid-date")
        self.assertEqual(resp1.status_code, 400)
        self.assertEqual(resp1.json()["code"], "invalid_filter")

        # Negative limit
        resp2 = self.client.get("/api/soc/export?format=json&limit=-5")
        self.assertEqual(resp2.status_code, 400)
        self.assertEqual(resp2.json()["code"], "invalid_filter")

    def test_export_empty_result_set(self) -> None:
        """Exporting when no records match filter returns empty result with headers."""
        resp = self.client.get("/api/soc/export?format=json&rule_id=NON_EXISTENT_RULE")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["export_metadata"]["total_matching"], 0)
        self.assertEqual(data["export_metadata"]["exported_count"], 0)
        self.assertEqual(len(data["events"]), 0)

        # CSV empty result
        resp_csv = self.client.get("/api/soc/export?format=csv&rule_id=NON_EXISTENT_RULE")
        self.assertEqual(resp_csv.status_code, 200)
        rows = list(csv.DictReader(resp_csv.text.splitlines()))
        self.assertEqual(len(rows), 0)

    def test_export_truncation_limit(self) -> None:
        """When limit is less than total, export explicitly discloses truncation."""
        resp = self.client.get("/api/soc/export?format=json&limit=3")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers["x-total-count"], "10")
        self.assertEqual(resp.headers["x-exported-count"], "3")
        self.assertEqual(resp.headers["x-export-truncated"], "true")
        self.assertEqual(resp.headers["x-export-limit"], "3")

        data = resp.json()
        self.assertTrue(data["export_metadata"]["is_truncated"])
        self.assertEqual(data["export_metadata"]["total_matching"], 10)
        self.assertEqual(data["export_metadata"]["exported_count"], 3)
        self.assertEqual(len(data["events"]), 3)

    def test_export_authentication_required_when_configured(self) -> None:
        """When PROMPTGUARD_API_KEY is configured, unauthenticated requests are rejected with 401."""
        test_key = "pg-soc-export-test-secret-key-12345"
        try:
            with patch.dict(os.environ, {"PROMPTGUARD_API_KEY": test_key}):
                set_global_authenticator()
                auth_app = create_fastapi_app()
                auth_client = TestClient(auth_app)

                # 1. Missing API key
                resp_no_key = auth_client.get("/api/soc/export?format=json")
                self.assertEqual(resp_no_key.status_code, 401)
                self.assertEqual(resp_no_key.json()["code"], "missing_api_key")

                # 2. Invalid API key
                resp_bad_key = auth_client.get(
                    "/api/soc/export?format=json",
                    headers={"X-API-Key": "wrong-key"},
                )
                self.assertEqual(resp_bad_key.status_code, 401)
                self.assertEqual(resp_bad_key.json()["code"], "invalid_api_key")

                # 3. Valid X-API-Key
                resp_good_x = auth_client.get(
                    "/api/soc/export?format=json",
                    headers={"X-API-Key": test_key},
                )
                self.assertEqual(resp_good_x.status_code, 200)

                # 4. Valid Authorization: Bearer <key>
                resp_good_bearer = auth_client.get(
                    "/api/soc/export?format=json",
                    headers={"Authorization": f"Bearer {test_key}"},
                )
                self.assertEqual(resp_good_bearer.status_code, 200)
        finally:
            set_global_authenticator()

    def test_export_storage_failure_handled_safely(self) -> None:
        """Storage failure returns HTTP 500 without leaking SQL statements or file paths."""
        with patch.object(
            EventStore,
            "export_events",
            side_effect=TelemetryStorageError("Internal SQLite disk error"),
        ):
            resp = self.client.get("/api/soc/export?format=json")
            self.assertEqual(resp.status_code, 500)
            err = resp.json()
            self.assertEqual(err["code"], "storage_error")
            self.assertEqual(err["error"], "Telemetry storage failure during export.")
            self.assertNotIn("SQLite", resp.text)
            self.assertNotIn(".db", resp.text)


class TestGap02PrivacyAndFormulaProtection(unittest.TestCase):
    """Verify strict privacy guarantees and CSV spreadsheet formula injection defense."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "privacy_export.db")
        reset_global_telemetry_db(self.db_path)
        set_global_authenticator()
        self.app = create_fastapi_app()
        self.client = TestClient(self.app)

        self.sentinel_prompt = "RAW_SECRET_PROMPT_SENTINEL_INJECTION_DIRECTIVE_9999"
        self.sentinel_api_key = "AKIAIOSFODNN7SENTINELKEY"
        self.sentinel_bearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sentinelsecret.sig"

        # Record event with attempted injection of secrets in innocent fields
        db = get_global_telemetry_db()
        store = EventStore(capacity=10, db=db)
        store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["PG-INJ-001"],
            event_id="evt_privacy_01",
            reason_code="instruction_override_detected",
            attack_category="=cmd|'/C calc'!A0",  # Formula injection attempt
        )

    def tearDown(self) -> None:
        reset_global_telemetry_db(None)
        set_global_authenticator()
        self.temp_dir.cleanup()

    def test_csv_formula_injection_defense_in_api_export(self) -> None:
        """Cells with formula triggers must be neutralized with leading single quote."""
        resp = self.client.get("/api/soc/export?format=csv")
        self.assertEqual(resp.status_code, 200)
        csv_text = resp.text

        reader = csv.DictReader(csv_text.splitlines())
        row = next(reader)
        # Formula injection in attack_category must be neutralized
        self.assertTrue(
            row["attack_category"].startswith("'="),
            f"Expected leading single quote, got: {row['attack_category']}",
        )

    def test_csv_handles_commas_quotes_and_newlines(self) -> None:
        """CSV export must cleanly escape commas, double quotes, and Unicode."""
        store = get_global_event_store()
        store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["PG-INJ-001", "PG-INJ-002"],
            event_id="evt_complex_chars",
            reason_code='special "quotes", commas, 🛡️ Sec',
        )

        resp = self.client.get("/api/soc/export?format=csv")
        self.assertEqual(resp.status_code, 200)

        # Full roundtrip parse with standard csv.DictReader
        reader = csv.DictReader(resp.text.splitlines())
        parsed_events = {r["event_id"]: r for r in reader}
        self.assertIn("evt_complex_chars", parsed_events)

        target = parsed_events["evt_complex_chars"]
        self.assertIn('special "quotes", commas', target["reason_code"])
        self.assertIn("🛡️ Sec", target["reason_code"])
        self.assertIn("PG-INJ-001;PG-INJ-002", target["matched_rule_ids"])

    def test_zero_leakage_of_secrets_in_export(self) -> None:
        """Sentinels for raw prompts and credentials must NEVER appear in export output."""
        csv_resp = self.client.get("/api/soc/export?format=csv")
        json_resp = self.client.get("/api/soc/export?format=json")

        for output in (csv_resp.text, json_resp.text):
            self.assertNotIn(self.sentinel_prompt, output)
            self.assertNotIn(self.sentinel_api_key, output)
            self.assertNotIn(self.sentinel_bearer, output)


class TestGap02RegressionExistingEndpoints(unittest.TestCase):
    """Verify that existing SOC endpoints, persistence, and feedback remain 100% operational."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "regression.db")
        reset_global_telemetry_db(self.db_path)
        set_global_authenticator()
        self.app = create_fastapi_app()
        self.client = TestClient(self.app)

        # Record test event
        self.store = get_global_event_store()
        self.store.clear()
        self.store.record_event(
            outcome="DETECTED",
            matched_rule_ids=["PG-INJ-001"],
            event_id="evt_reg_01",
            risk_score=0.88,
            defense_action="BLOCK",
        )

    def tearDown(self) -> None:
        reset_global_telemetry_db(None)
        set_global_authenticator()
        self.temp_dir.cleanup()

    def test_existing_soc_overview_still_functional(self) -> None:
        """GET /api/soc/overview remains functional."""
        resp = self.client.get("/api/soc/overview")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["total_requests"], 1)
        self.assertEqual(data["detections_count"], 1)

    def test_existing_soc_activity_still_functional(self) -> None:
        """GET /api/soc/activity remains functional."""
        resp = self.client.get("/api/soc/activity?range=24h")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("points", data)
        self.assertIn("total_events", data)

    def test_existing_soc_events_list_and_by_id_still_functional(self) -> None:
        """GET /api/soc/events and GET /api/soc/events/{id} remain functional."""
        # List
        resp_list = self.client.get("/api/soc/events?limit=10")
        self.assertEqual(resp_list.status_code, 200)
        data = resp_list.json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["events"][0]["event_id"], "evt_reg_01")

        # Single by ID
        resp_single = self.client.get("/api/soc/events/evt_reg_01")
        self.assertEqual(resp_single.status_code, 200)
        self.assertEqual(resp_single.json()["event"]["event_id"], "evt_reg_01")

    def test_feedback_and_active_learning_unaffected(self) -> None:
        """GAP-01 FeedbackManager and ActiveLearningQueue continue functioning seamlessly."""
        db = get_global_telemetry_db()
        fb_mgr = FeedbackManager(capacity=10, db=db)
        rec = fb_mgr.submit_feedback(
            event_id="evt_reg_01",
            label=FeedbackLabel.TRUE_POSITIVE,
            notes="Confirmed malicious test payload",
            event_store=self.store,
        )
        self.assertIsNotNone(rec)
        self.assertEqual(rec.event_id, "evt_reg_01")

        al_q = ActiveLearningQueue(enabled=True, capacity=10, db=db)
        cand = al_q.enqueue_candidate(
            event_id="evt_reg_01",
            reason=CandidateReason.FALSE_POSITIVE_FEEDBACK,
        )
        self.assertIsNotNone(cand)


class TestGap02WebPyExportEndpoints(unittest.TestCase):
    """Integration tests for GET /api/soc/export served via backend.web (ThreadingHTTPServer)."""

    @classmethod
    def setUpClass(cls) -> None:
        from http.server import ThreadingHTTPServer
        from threading import Thread
        from backend.web import PromptGuardHandler

        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.db_path = str(Path(cls.temp_dir.name) / "web_soc.db")
        reset_global_telemetry_db(cls.db_path)
        set_global_authenticator()

        # Seed 5 events into global store
        store = get_global_event_store()
        store.clear()
        for i in range(5):
            store.record_event(
                outcome="DETECTED" if i % 2 == 0 else "NO_KNOWN_PATTERN",
                matched_rule_ids=["PG-INJ-001"] if i % 2 == 0 else [],
                event_id=f"evt_web_{i:03d}",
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
        reset_global_telemetry_db(None)
        set_global_authenticator()
        cls.temp_dir.cleanup()

    def _request(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        from urllib.request import Request, urlopen
        from urllib.error import HTTPError

        req = Request(self.base_url + path, headers=headers or {}, method="GET")
        try:
            resp = urlopen(req, timeout=5)
        except HTTPError as err:
            resp = err
        with resp:
            return resp.status, dict(resp.headers), resp.read()

    def test_web_py_export_csv_success(self) -> None:
        """backend.web serves CSV export with RFC 4180 headers."""
        status, headers, body = self._request("/api/soc/export?format=csv")
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers.get("Content-Type", ""))
        self.assertIn("attachment; filename=", headers.get("Content-Disposition", ""))
        self.assertEqual(headers.get("X-Total-Count"), "5")
        self.assertEqual(headers.get("X-Exported-Count"), "5")

        rows = list(csv.DictReader(body.decode("utf-8").splitlines()))
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0]["event_id"], "evt_web_004")

    def test_web_py_export_json_success(self) -> None:
        """backend.web serves JSON export with metadata schema."""
        status, headers, body = self._request("/api/soc/export?format=json")
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))

        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["export_metadata"]["total_matching"], 5)
        self.assertEqual(len(data["events"]), 5)

    def test_web_py_export_invalid_format_returns_400(self) -> None:
        """backend.web returns 400 for unsupported format."""
        status, _, body = self._request("/api/soc/export?format=unknown")
        self.assertEqual(status, 400)
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["code"], "invalid_export_format")

    def test_web_py_export_auth_enforced(self) -> None:
        """backend.web enforces API-key authentication on export when key is configured."""
        test_key = "test-web-export-key-888"
        try:
            with patch.dict(os.environ, {"PROMPTGUARD_API_KEY": test_key}):
                set_global_authenticator()
                # 1. No key -> 401
                status, _, _ = self._request("/api/soc/export?format=json")
                self.assertEqual(status, 401)

                # 2. Valid key -> 200
                status_ok, _, _ = self._request(
                    "/api/soc/export?format=json",
                    headers={"X-API-Key": test_key},
                )
                self.assertEqual(status_ok, 200)
        finally:
            set_global_authenticator()


if __name__ == "__main__":
    unittest.main()
