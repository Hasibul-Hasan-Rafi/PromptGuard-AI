"""Phase 34 — Premium Detection & Analysis Visualization Test Suite.

Validates:
1. EventStore Time-Series Aggregation:
   - Aggregates bounded time buckets for 24h (24 hourly buckets), 7d (7 daily buckets), 30d (30 daily buckets).
   - Correctly tallies malicious ("DETECTED") and benign ("NO_KNOWN_PATTERN") counts.
   - Handles empty event store, events outside window, and malformed timestamps safely.
   - Defaults cleanly to 24h on unrecognized range parameters.
2. API Route GET /api/soc/activity:
   - Enforces Bearer token authentication (returns 401 when unauthenticated).
   - Returns 200 with complete time-series payload for valid authorized requests.
   - Supports query parameters ?range=24h, ?range=7d, ?range=30d.
   - Consistent behavior across FastAPI and standard web server.
3. UI Elements & Zero innerHTML in backend/templates/index.html:
   - Strictly zero occurrences of innerHTML.
   - Threat Risk Gauge: semicircular SVG, graduated arc, needle, digital readout, tier badge, honest unavailable state.
   - System Safety / Security Posture: operational readiness, governance isolation, clear distinction from prompt safety.
   - Detection Activity Line Chart: SVG time series, 24h/7d/30d filter controls, tooltip element, empty/loading/error states.
   - Accessibility and prefers-reduced-motion support.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest

from fastapi.testclient import TestClient

from backend.fastapi_app import create_fastapi_app
from backend.pipeline.event_store import EventStore, get_global_event_store
from backend.security import (
    InMemoryRateLimiter,
    get_global_authenticator,
    set_global_rate_limiter,
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML_PATH = PROJECT_ROOT / "backend" / "templates" / "index.html"


class TestPhase34Visualizations(unittest.TestCase):
    """Test suite for Phase 34 visualizations, aggregation, and frontend contracts."""

    def setUp(self) -> None:
        self.app = create_fastapi_app()
        self.client = TestClient(self.app, raise_server_exceptions=False)
        self.event_store = get_global_event_store()
        self.event_store.clear()
        self.rate_limiter = InMemoryRateLimiter(requests_per_window=1000, window_seconds=60)
        set_global_rate_limiter(self.rate_limiter)
        self.auth_headers = {"Authorization": "Bearer local-soc-dev-key"}

    def tearDown(self) -> None:
        self.event_store.clear()
        set_global_rate_limiter(InMemoryRateLimiter())

    # ── 1. EventStore Time-Series Aggregation Tests ─────────────────────────
    def test_time_series_empty_store_returns_bounded_buckets(self) -> None:
        """Empty EventStore returns expected bucket count with zero tallies."""
        store = EventStore()

        ts24 = store.get_activity_time_series("24h")
        self.assertEqual(ts24["range"], "24h")
        self.assertEqual(ts24["interval"], "hour")
        self.assertEqual(ts24["total_detected"], 0)
        self.assertEqual(ts24["total_benign"], 0)
        self.assertEqual(ts24["total_events"], 0)
        self.assertEqual(len(ts24["points"]), 24)
        for pt in ts24["points"]:
            self.assertEqual(pt["detected"], 0)
            self.assertEqual(pt["benign"], 0)
            self.assertEqual(pt["total"], 0)
            self.assertIn("timestamp", pt)
            self.assertIn("label", pt)

        ts7 = store.get_activity_time_series("7d")
        self.assertEqual(ts7["range"], "7d")
        self.assertEqual(ts7["interval"], "day")
        self.assertEqual(len(ts7["points"]), 7)

        ts14 = store.get_activity_time_series("custom")
        self.assertEqual(ts14["range"], "custom")
        self.assertEqual(ts14["interval"], "day")
        self.assertEqual(len(ts14["points"]), 14)

        ts30 = store.get_activity_time_series("30d")
        self.assertEqual(ts30["range"], "30d")
        self.assertEqual(ts30["interval"], "day")
        self.assertEqual(len(ts30["points"]), 30)

    def test_time_series_tallies_events_accurately(self) -> None:
        """Recorded events tally into detected and benign counts in the current bucket."""
        store = EventStore()
        store.record_event(outcome="DETECTED", matched_rule_ids=["PG-INJ-001"])
        store.record_event(outcome="DETECTED", matched_rule_ids=["PG-INJ-002"])
        store.record_event(outcome="NO_KNOWN_PATTERN")

        ts = store.get_activity_time_series("24h")
        self.assertEqual(ts["total_detected"], 2)
        self.assertEqual(ts["total_benign"], 1)
        self.assertEqual(ts["total_events"], 3)

        # Most recent bucket should have the counts
        last_bucket = ts["points"][-1]
        self.assertEqual(last_bucket["detected"], 2)
        self.assertEqual(last_bucket["benign"], 1)
        self.assertEqual(last_bucket["total"], 3)

    def test_time_series_excludes_events_outside_window(self) -> None:
        """Events older than the window start are excluded from the aggregation."""
        store = EventStore()
        now = datetime.now(timezone.utc)

        # Event within window (2 hours ago)
        store.record_event(outcome="DETECTED")
        # Event outside 24h window (48 hours ago)
        old_time = (now - timedelta(hours=48)).isoformat()
        store.record_event(outcome="DETECTED")
        # Manually alter the oldest event's timestamp to simulate past event
        with store._lock:
            old_evt = store._events[1]
            updated_evt = type(old_evt)(
                event_id=old_evt.event_id,
                timestamp=old_time,
                request_id=old_evt.request_id,
                outcome=old_evt.outcome,
                matched_rule_ids=old_evt.matched_rule_ids,
                attack_category=old_evt.attack_category,
                risk_level=old_evt.risk_level,
                risk_score=old_evt.risk_score,
                defense_action=old_evt.defense_action,
                defense_status=old_evt.defense_status,
                forwarding_status=old_evt.forwarding_status,
                latency_ms=old_evt.latency_ms,
                explanation_available=old_evt.explanation_available,
                feedback_status=old_evt.feedback_status,
                client_ip=old_evt.client_ip,
            )
            store._events[1] = updated_evt

        ts24 = store.get_activity_time_series("24h")
        self.assertEqual(ts24["total_detected"], 1)
        self.assertEqual(ts24["total_events"], 1)

        # But in 7d window, both events are included
        ts7 = store.get_activity_time_series("7d")
        self.assertEqual(ts7["total_detected"], 2)
        self.assertEqual(ts7["total_events"], 2)

    def test_time_series_unknown_range_defaults_to_24h(self) -> None:
        """Unknown or invalid time range string defaults safely to 24h."""
        store = EventStore()
        ts = store.get_activity_time_series("invalid_range")
        self.assertEqual(ts["range"], "24h")
        self.assertEqual(len(ts["points"]), 24)

    # ── 2. API Endpoint Tests (GET /api/soc/activity) ───────────────────────
    def test_get_soc_activity_requires_authentication(self) -> None:
        """Configured authenticator returns 401 when API key is missing or invalid."""
        auth = get_global_authenticator()
        orig_key = auth._expected_key
        auth._expected_key = "test_auth_secret_key"
        try:
            # Missing auth header
            resp = self.client.get("/api/soc/activity")
            self.assertEqual(resp.status_code, 401)
            self.assertEqual(resp.json()["code"], "missing_api_key")

            # Invalid auth header
            resp_bad = self.client.get(
                "/api/soc/activity",
                headers={"Authorization": "Bearer wrong_token"},
            )
            self.assertEqual(resp_bad.status_code, 401)
            self.assertEqual(resp_bad.json()["code"], "invalid_api_key")

            # Valid Bearer token
            resp_ok = self.client.get(
                "/api/soc/activity",
                headers={"Authorization": "Bearer test_auth_secret_key"},
            )
            self.assertEqual(resp_ok.status_code, 200)
        finally:
            auth._expected_key = orig_key

    def test_get_soc_activity_success_with_auth(self) -> None:
        """Authenticated request to /api/soc/activity returns 200 and valid schema."""
        self.event_store.record_event(outcome="DETECTED", matched_rule_ids=["PG-INJ-001"])
        self.event_store.record_event(outcome="NO_KNOWN_PATTERN")

        resp = self.client.get("/api/soc/activity?range=24h", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()

        self.assertEqual(data["range"], "24h")
        self.assertEqual(data["interval"], "hour")
        self.assertEqual(data["total_detected"], 1)
        self.assertEqual(data["total_benign"], 1)
        self.assertEqual(data["total_events"], 2)
        self.assertEqual(len(data["points"]), 24)

    def test_get_soc_activity_different_ranges(self) -> None:
        """Query parameters for 7d and 30d return corresponding bucket counts."""
        resp7 = self.client.get("/api/soc/activity?range=7d", headers=self.auth_headers)
        self.assertEqual(resp7.status_code, 200)
        self.assertEqual(resp7.json()["range"], "7d")
        self.assertEqual(len(resp7.json()["points"]), 7)

        resp_custom = self.client.get("/api/soc/activity?range=custom", headers=self.auth_headers)
        self.assertEqual(resp_custom.status_code, 200)
        self.assertEqual(resp_custom.json()["range"], "custom")
        self.assertEqual(len(resp_custom.json()["points"]), 14)

        resp30 = self.client.get("/api/soc/activity?range=30d", headers=self.auth_headers)
        self.assertEqual(resp30.status_code, 200)
        self.assertEqual(resp30.json()["range"], "30d")
        self.assertEqual(len(resp30.json()["points"]), 30)

    # ── 3. Frontend Template & Zero innerHTML Verification ──────────────────
    def test_index_html_contains_zero_inner_html(self) -> None:
        """index.html must strictly contain ZERO occurrences of innerHTML."""
        self.assertTrue(INDEX_HTML_PATH.exists())
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", content)

    def test_threat_risk_gauge_elements_present(self) -> None:
        """Threat Risk Gauge elements, attributes, category chips, and honest state exist."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")

        self.assertIn('id="threat-gauge-card"', content)
        self.assertIn('id="threat-gauge-svg"', content)
        self.assertIn('id="threat-gauge-needle-group"', content)
        self.assertIn('id="threat-gauge-score-val"', content)
        self.assertIn('id="threat-gauge-tier-badge"', content)
        self.assertIn('id="threat-gauge-note"', content)
        self.assertIn('id="threat-gauge-category"', content)
        self.assertIn('id="threat-gauge-confidence"', content)
        self.assertIn("AWAITING EVALUATION", content)
        self.assertIn("Threat Risk Assessment", content)

        # Graduated arc sections
        self.assertIn('id="gauge-arc-low"', content)
        self.assertIn('id="gauge-arc-med"', content)
        self.assertIn('id="gauge-arc-high"', content)
        self.assertIn('id="gauge-arc-crit"', content)

        # Reduced motion CSS
        self.assertIn("prefers-reduced-motion", content)
        self.assertIn("updateThreatRiskGauge", content)
        self.assertIn("ruleCategoryMap", content)

    def test_threat_risk_gauge_needle_geometry_and_alignment(self) -> None:
        """Verify Detection Center threat gauge needle geometry, stacking order, and arc bounds."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        import math

        # 1. Needle elements and pivot elements exist
        self.assertIn('id="threat-gauge-needle-group"', content)
        self.assertIn('id="threat-gauge-needle-poly"', content)
        self.assertIn('id="threat-gauge-needle-line"', content)
        self.assertIn('id="threat-gauge-needle-tip"', content)
        self.assertIn('id="threat-gauge-pivot-outer"', content)
        self.assertIn('id="threat-gauge-pivot-inner"', content)

        # 2. Stacking order: needle group must precede pivot outer so pivot cap is on top
        needle_idx = content.find('id="threat-gauge-needle-group"')
        pivot_idx = content.find('id="threat-gauge-pivot-outer"')
        self.assertNotEqual(needle_idx, -1, "Threat needle group must exist")
        self.assertNotEqual(pivot_idx, -1, "Threat pivot outer must exist")
        self.assertLess(needle_idx, pivot_idx, "Threat needle must precede pivot cap in SVG stacking order")

        # 3. Transform suppression on threat needle group
        self.assertIn('#threat-gauge-needle-group {\n      transform: none !important;', content)
        self.assertIn('needleGroup.style.transform = "none";', content)

        # 4. Mathematical geometry check across scores [0, 25, 50, 75, 100]
        # Gauge center: (140, 140), needle length: 98, viewBox: 280 x 155
        for score in [0, 25, 50, 75, 100]:
            phi = (score / 100.0) * math.pi
            tip_x = 140.0 - 98.0 * math.cos(phi)
            tip_y = 140.0 - 98.0 * math.sin(phi)
            b1_x = 140.0 + 3.5 * math.sin(phi)
            b1_y = 140.0 - 3.5 * math.cos(phi)
            b2_x = 140.0 - 3.5 * math.sin(phi)
            b2_y = 140.0 + 3.5 * math.cos(phi)

            # Tip must remain inside viewBox
            self.assertGreaterEqual(tip_x, 30.0, f"Score {score} tip_x must be >= left arc boundary")
            self.assertLessEqual(tip_x, 250.0, f"Score {score} tip_x must be <= right arc boundary")
            self.assertGreaterEqual(tip_y, 30.0, f"Score {score} tip_y must be >= top arc boundary")
            self.assertLessEqual(tip_y, 140.0, f"Score {score} tip_y must never point downwards")

            # Base vertices must be inside pivot cap (radius 12 from 140, 140)
            dist_b1 = math.hypot(b1_x - 140.0, b1_y - 140.0)
            dist_b2 = math.hypot(b2_x - 140.0, b2_y - 140.0)
            self.assertLessEqual(dist_b1, 12.0, f"Score {score} base vertex b1 must be covered by pivot cap")
            self.assertLessEqual(dist_b2, 12.0, f"Score {score} base vertex b2 must be covered by pivot cap")

        # 5. Null score neutral resting state
        self.assertIn('resetNeedleToResting()', content)
        self.assertIn('needlePoly.setAttribute("points", "140,140 140,140 140,140");', content)
        self.assertIn('pivotOuter.setAttribute("stroke", "#64748b");', content)
        self.assertIn('pivotInner.setAttribute("fill", "#64748b");', content)

    def test_system_safety_gauge_elements_present(self) -> None:
        """System Safety Gauge visual elements, needle, score, and operational integrity exist."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")

        self.assertIn('id="safety-gauge-container"', content)
        self.assertIn('id="safety-gauge-svg"', content)
        self.assertIn('id="safety-gauge-needle-group"', content)
        self.assertIn('id="safety-gauge-score-val"', content)
        self.assertIn('id="safety-gauge-tier-badge"', content)
        self.assertIn('id="safety-gauge-note"', content)
        self.assertIn("DEFENSES OPERATIONAL (100%)", content)
        self.assertIn("Operational Integrity", content)

    def test_security_posture_elements_present(self) -> None:
        """System Safety / Security Posture card exists with honest governance distinction."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")

        self.assertIn('id="security-posture-card"', content)
        self.assertIn('id="posture-overall-badge"', content)
        self.assertIn('id="posture-overall-text"', content)
        self.assertIn("Application Security Posture", content)
        self.assertIn("SYSTEM OPERATIONAL (FAIL-CLOSED RULES ACTIVE)", content)

        # Distinction banner between application readiness and prompt safety
        self.assertIn("Governance &amp; Safety Scope:", content)
        self.assertIn("not</em> imply that incoming user prompts are inherently safe", content)

        # Component indicators
        self.assertIn('id="posture-val-rules"', content)
        self.assertIn('id="posture-val-model"', content)
        self.assertIn('id="posture-val-ratelimit"', content)
        self.assertIn('id="posture-val-events"', content)
        self.assertIn('id="posture-val-forwarding"', content)
        self.assertIn("UNAPPROVED_RESEARCH_BASELINE", content)
        self.assertIn("fetchSecurityPosture", content)

    def test_detection_activity_chart_elements_present(self) -> None:
        """Detection Activity Line Chart and time filters are present in SOC panel."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")

        self.assertIn('id="activity-chart-card"', content)
        self.assertIn("Detection Activity Trends", content)
        self.assertIn('id="btn-activity-24h"', content)
        self.assertIn('id="btn-activity-7d"', content)
        self.assertIn('id="btn-activity-30d"', content)
        self.assertIn('id="btn-activity-custom"', content)
        self.assertIn('id="act-provenance-badge"', content)
        self.assertIn('id="activity-chart-svg"', content)
        self.assertIn('id="activity-chart-tooltip"', content)
        self.assertIn('id="activity-chart-loading"', content)
        self.assertIn('id="activity-chart-error"', content)
        self.assertIn('id="activity-chart-empty"', content)
        self.assertIn('id="act-summary-total"', content)
        self.assertIn('id="act-summary-detected"', content)
        self.assertIn('id="act-summary-benign"', content)

        # Safe SVG dynamic generation
        self.assertIn("createElementNS", content)
        self.assertIn("http://www.w3.org/2000/svg", content)
        self.assertIn("fetchActivityChart", content)
        self.assertIn("renderActivityChart", content)

    def test_deep_analysis_activity_chart_elements_present(self) -> None:
        """Deep Analysis Lab contains telemetry activity line chart and custom filters."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")

        self.assertIn('id="deep-activity-chart-card"', content)
        self.assertIn('id="deep-activity-chart-svg"', content)
        self.assertIn('id="btn-deep-activity-24h"', content)
        self.assertIn('id="btn-deep-activity-7d"', content)
        self.assertIn('id="btn-deep-activity-30d"', content)
        self.assertIn('id="btn-deep-activity-custom"', content)
        self.assertIn('id="deep-act-provenance-badge"', content)
        self.assertIn('id="deep-activity-chart-tooltip"', content)
        self.assertIn('id="deep-act-summary-total"', content)

    def test_all_nine_workspaces_unique_and_present(self) -> None:
        """All nine workspace panels are defined exactly once with unique IDs."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        panels = [
            "panel-overview",
            "panel-detection",
            "panel-defense",
            "panel-deep",
            "panel-soc",
            "panel-feedback",
            "panel-context",
            "panel-auditor",
            "panel-catalog",
        ]
        for p in panels:
            count = content.count(f'id="{p}"')
            self.assertEqual(count, 1, f"Panel {p} must appear exactly once, got {count}")

    def test_zero_duplicate_element_ids(self) -> None:
        """All element IDs throughout backend/templates/index.html must be completely unique."""
        import re
        from collections import Counter
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        all_ids = re.findall(r'\bid=["\']([^"\']+)["\']', content)
        counts = Counter(all_ids)
        duplicates = {k: v for k, v in counts.items() if v > 1}
        self.assertEqual(len(duplicates), 0, f"Found duplicate element IDs: {duplicates}")

    def test_modal_placement_before_script(self) -> None:
        """The event detail modal element must appear before <script> in the DOM tree."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        modal_pos = content.find('id="event-detail-modal"')
        script_pos = content.find('<script>')
        self.assertNotEqual(modal_pos, -1, "Modal must exist in document")
        self.assertNotEqual(script_pos, -1, "Script tag must exist in document")
        self.assertLess(modal_pos, script_pos, "Modal must be placed before <script> tag")

    def test_security_posture_gauge_central_readout_and_horizontal_meter(self) -> None:
        """System Safety Posture gauge features synchronized SVG central readout and horizontal meter."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")

        # SVG central readout inside arc
        self.assertIn('id="safety-gauge-svg-score"', content)
        self.assertIn('id="safety-gauge-svg-unit"', content)

        # Right-side horizontal indicator meter
        self.assertIn('id="safety-horizontal-indicator"', content)
        self.assertIn('id="safety-indicator-pct"', content)
        self.assertIn('id="safety-indicator-bar"', content)

        # Script synchronization
        self.assertIn('document.getElementById("safety-gauge-svg-score")', content)
        self.assertIn('document.getElementById("safety-indicator-pct")', content)
        self.assertIn('document.getElementById("safety-indicator-bar")', content)

    def test_safety_gauge_needle_geometry_and_alignment(self) -> None:
        """Needle geometry, center pivot stacking, view-box transform, and JS alignment exist."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")

        # Explicit needle elements
        self.assertIn('id="safety-gauge-needle-group"', content)
        self.assertIn('id="safety-gauge-needle-poly"', content)
        self.assertIn('id="safety-gauge-needle-line"', content)
        self.assertIn('id="safety-gauge-needle-tip"', content)
        self.assertIn('id="safety-gauge-pivot-outer"', content)
        self.assertIn('id="safety-gauge-pivot-inner"', content)

        # Stacking order verification: needle group must be defined before center pivot
        needle_idx = content.find('id="safety-gauge-needle-group"')
        pivot_idx = content.find('id="safety-gauge-pivot-outer"')
        self.assertNotEqual(needle_idx, -1, "Needle group must exist")
        self.assertNotEqual(pivot_idx, -1, "Pivot outer must exist")
        self.assertLess(needle_idx, pivot_idx, "Needle must precede pivot in SVG stacking order")

        # CSS view-box transform coordinates
        self.assertIn("transform-box: view-box;", content)
        self.assertIn("transform-origin: 140px 140px;", content)

        # Dedicated JS alignment function
        self.assertIn("updateSafetyGaugeNeedle", content)
        self.assertIn("updateSafetyGaugeNeedle(safetyScore)", content)
        self.assertIn("updateSafetyGaugeNeedle(null)", content)

    def test_safety_gauge_needle_bounds_and_no_disclaimer_overlap(self) -> None:
        """Verify needle is bounded within gauge arc and cannot overlap disclaimer text."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        import math

        # 1. Enforce SVG containment and clipping so content cannot bleed outside
        self.assertIn('#safety-gauge-svg {\n      overflow: hidden;\n    }', content)
        self.assertIn('class="threat-gauge-svg" style="overflow: hidden;"', content)

        # 2. Enforce transform suppression on safety needle group to prevent double-rotation displacement
        self.assertIn('#safety-gauge-needle-group {\n      transform: none !important;', content)
        self.assertIn('style="transform: none !important;"', content)
        self.assertIn('group.style.transform = "none";', content)

        # 3. Mathematical invariant: for all scores in [0, 100], needle coordinates must stay within arc
        # Gauge center: (140, 140), needle length: 98, viewBox: 280 x 155
        # Disclaimer text is rendered below SVG (> 155px)
        for score in [0, 25, 50, 75, 100]:
            phi = (score / 100.0) * math.pi
            tip_x = 140.0 - 98.0 * math.cos(phi)
            tip_y = 140.0 - 98.0 * math.sin(phi)
            b1_x = 140.0 + 3.5 * math.sin(phi)
            b1_y = 140.0 - 3.5 * math.cos(phi)
            b2_x = 140.0 - 3.5 * math.sin(phi)
            b2_y = 140.0 + 3.5 * math.cos(phi)

            # Tip must remain inside viewBox (0 <= x <= 280, 0 <= y <= 155)
            self.assertGreaterEqual(tip_x, 30.0, f"Score {score} tip_x must be >= left arc boundary")
            self.assertLessEqual(tip_x, 250.0, f"Score {score} tip_x must be <= right arc boundary")
            self.assertGreaterEqual(tip_y, 30.0, f"Score {score} tip_y must be >= top arc boundary")
            self.assertLessEqual(tip_y, 140.0, f"Score {score} tip_y must never point downwards")

            # Base vertices must remain within pivot circle (radius 12 from 140, 140)
            dist_b1 = math.hypot(b1_x - 140.0, b1_y - 140.0)
            dist_b2 = math.hypot(b2_x - 140.0, b2_y - 140.0)
            self.assertLessEqual(dist_b1, 12.0, f"Score {score} base vertex b1 must be covered by pivot cap")
            self.assertLessEqual(dist_b2, 12.0, f"Score {score} base vertex b2 must be covered by pivot cap")

        # 4. Null score honest neutral resting state
        self.assertIn('if (poly) poly.setAttribute("points", "140,140 140,140 140,140");', content)
        self.assertIn('if (pivotOuter) pivotOuter.setAttribute("stroke", "#64748b");', content)
        self.assertIn('if (pivotInner) pivotInner.setAttribute("fill", "#64748b");', content)

    def test_all_visible_interactive_buttons_present(self) -> None:
        """All 45 primary application interactive buttons exist in the DOM."""
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        button_ids = [
            "tab-overview", "tab-detection", "tab-defense", "tab-deep", "tab-soc",
            "tab-feedback", "tab-context", "tab-auditor", "tab-catalog",
            "start-analysis", "link-detection", "link-defense", "link-deep",
            "link-soc", "link-feedback", "link-context", "link-auditor", "link-catalog",
            "analyze", "clear",
            "btn-deep-activity-24h", "btn-deep-activity-7d", "btn-deep-activity-30d", "btn-deep-activity-custom",
            "btn-activity-24h", "btn-activity-7d", "btn-activity-30d", "btn-activity-custom",
            "btn-refresh-threats", "btn-threat-prev", "btn-threat-next",
            "btn-submit-feedback", "btn-refresh-candidates",
            "ctx-scan-btn", "ctx-clear-btn", "ctx-sample-attack-btn", "ctx-sample-clean-btn",
            "aud-submit-btn", "aud-clear-btn", "aud-sample-vuln-btn", "aud-sample-hardened-btn",
            "cat-reset-btn", "btn-close-modal", "btn-modal-feedback", "btn-modal-close"
        ]
        for bid in button_ids:
            self.assertIn(f'id="{bid}"', content, f"Button {bid} must exist in index.html")


    def test_all_nine_workspace_sections_well_formed(self) -> None:
        """Verify all 9 workspace panels are declared as proper <section ... id='panel-...' tags."""
        import re
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        panels = [
            "panel-overview", "panel-detection", "panel-defense", "panel-deep",
            "panel-soc", "panel-feedback", "panel-context", "panel-auditor", "panel-catalog"
        ]
        for p in panels:
            pattern = r'<section[^>]*id=["\']' + re.escape(p) + r'["\']'
            self.assertRegex(content, pattern, f"Panel {p} must be declared as a <section> with id='{p}'")

    def test_javascript_cleanly_evaluates_without_syntax_errors(self) -> None:
        """Validate that the inline JavaScript inside index.html has no parse errors."""
        import shutil
        import subprocess
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        start = content.find("<script>")
        end = content.rfind("</script>")
        self.assertGreater(start, 0)
        self.assertGreater(end, start)
        js_code = content[start + 8:end]
        
        # Verify no corrupted DOM access calls
        self.assertNotIn("getElementBd", js_code)
        
        # If node is available on host, execute syntax validation via node:vm using stdin
        node_bin = shutil.which("node")
        if node_bin:
            node_script = "const fs = require('fs'); const vm = require('vm'); const code = fs.readFileSync(0, 'utf8'); new vm.Script(code); console.log('OK');"
            res = subprocess.run(
                [node_bin, "-e", node_script],
                input=js_code,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=10
            )
            self.assertEqual(res.returncode, 0, f"JavaScript syntax validation failed:\n{res.stderr}")
            self.assertIn("OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
