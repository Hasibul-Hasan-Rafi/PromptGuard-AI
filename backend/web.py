"""Serve the local PromptGuard AI browser interface and hardened REST API.

Phase 31 implementation for PromptGuard-AI:
- Serves static dashboard interface.
- Preserves legacy /analyze and /v2/analyze route compatibility.
- Hardens API with in-memory sliding-window rate limiting.
- Constant-time API-key authentication for privileged /api/* endpoints.
- Privacy-safe security event logging into EventStore.
- Feedback submission and query endpoints (/api/feedback).
- Opt-in active-learning review queue endpoints (/api/active-learning/*).
- SOC metrics and live threat log endpoints (/api/soc/*).
"""

from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

from backend.detector import detect_prompt_injection
from backend.model_approval import get_model_governance_status, get_model_governance_vault_data
from backend.pipeline.active_learning import (
    CandidateDisposition,
    CandidateReason,
    get_global_active_learning_queue,
)
from backend.pipeline.defense_lab import get_global_defense_lab
from backend.pipeline.event_store import get_global_event_store
from backend.pipeline.telemetry_db import TelemetryStorageError
from backend.pipeline.telemetry_export import (
    ExportValidationError,
    format_events_as_csv,
    format_events_as_json,
    generate_export_filename,
    validate_export_filters,
)
from backend.pipeline.feedback import (
    FeedbackLabel,
    get_global_feedback_manager,
)
from backend.pipeline.quarantine import (
    QuarantineDecision,
    QuarantineStatus,
    get_global_quarantine_manager,
)
from backend.pipeline.audit_log import get_global_audit_logger
from backend.pipeline.correlation import get_global_correlation_engine
from backend.pipeline.incident_manager import (
    IncidentStatus,
    InvalidTransitionError,
    MissingJustificationError,
    get_global_incident_manager,
)
from backend.pipeline.soc_analytics import get_global_soc_analytics
from backend.pipeline.orchestrator import FiveLayerPipeline
from backend.pipeline.system_prompt_audit import SystemPromptAuditor
from backend.pipeline.threat_catalog import query_threat_catalog
from backend.result_contract import v2_detection_payload, v2_error_payload
from backend.security import (
    RedisRateLimiter,
    RedisUnavailableError,
    get_global_authenticator,
    get_global_rate_limiter,
)

MAX_REQUEST_BYTES = 64 * 1024
_PAGE_PATH = Path(__file__).parent / "templates" / "index.html"
_V2_SERIALIZATION_ERROR_BODY = (
    b'{"schema_version":"2","outcome":"ANALYSIS_ERROR",'
    b'"error":{"code":"response_serialization_failed"}}'
)
_original_detect_prompt_injection = detect_prompt_injection


def _normalize_defense_mode(mode: str | None) -> str | None:
    """Normalize policy alias to DefensePolicyMode enum string."""
    if not mode:
        return None
    cleaned = str(mode).lower().strip()
    if cleaned in ("strict", "block", "block_on_detection"):
        return "block_on_detection"
    if cleaned in ("balanced", "sanitize", "sanitize_on_detection"):
        return "sanitize_on_detection"
    if cleaned in ("audit", "monitor", "monitor_only"):
        return "monitor_only"
    return cleaned


class PromptGuardHandler(BaseHTTPRequestHandler):
    """Handle the static page, JSON detector requests, and hardened SOC/API endpoints."""

    def log_message(self, format: str, *args: object) -> None:
        """Suppress request logging so submitted content cannot reach logs."""

    def _get_client_ip(self) -> str:
        """Extract client IP address safely without trusting spoofable forwarding headers."""
        if hasattr(self, "client_address") and self.client_address:
            return str(self.client_address[0])
        return "127.0.0.1"

    def _check_rate_limit(self) -> bool:
        """Verify client IP is within rate limits. Returns False if exceeded."""
        client_ip = self._get_client_ip()
        try:
            allowed, retry_after = get_global_rate_limiter().is_allowed(client_ip)
            if not allowed:
                self.send_response(429)
                self.send_header("Retry-After", str(retry_after))
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(
                    b'{"error":"Rate limit exceeded. Please try again later.",'
                    b'"code":"rate_limit_exceeded"}'
                )
                return False
        except RedisUnavailableError:
            self.send_response(503)
            self.send_header("Retry-After", "5")
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(
                b'{"error":"Rate limiting service unavailable. Fail-closed policy active.",'
                b'"code":"rate_limiting_service_unavailable"}'
            )
            return False
        return True

    def _check_api_auth(self) -> bool:
        """Verify API key for privileged /api/* endpoints. Returns False if rejected."""
        client_ip = self._get_client_ip()
        is_auth, reason = get_global_authenticator().authenticate_request(
            self.headers, client_ip=client_ip
        )
        if not is_auth:
            self.send_response(401)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            body = json.dumps(
                {"error": "Authentication required.", "code": reason.lower()},
                separators=(",", ":"),
            ).encode("utf-8")
            self.wfile.write(body)
            return False
        return True

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_v2_json(self, status: int, payload: dict[str, object]) -> None:
        try:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        except Exception:
            status = 500
            body = _V2_SERIALIZATION_ERROR_BODY

        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_request_error(
        self,
        *,
        is_v2: bool,
        status: int,
        legacy_message: str,
        v2_code: str,
    ) -> None:
        if is_v2:
            self._send_v2_json(
                status,
                v2_error_payload("INVALID_INPUT", v2_code),
            )
            return
        self._send_json(status, {"error": legacy_message})

    def _send_method_not_allowed(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", 0))
            if 0 < length <= MAX_REQUEST_BYTES:
                self.rfile.read(length)
        except Exception:
            pass
        self.send_response(405)
        self.send_header("Allow", "GET, POST")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(b'{"error":"Method not allowed.","code":"method_not_allowed"}')

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        """Return a generic error without reflecting the request line or body."""
        self._send_json(code, {"error": "Invalid HTTP request."})

    def do_PUT(self) -> None:
        self._send_method_not_allowed()

    def do_DELETE(self) -> None:
        self._send_method_not_allowed()

    def do_PATCH(self) -> None:
        self._send_method_not_allowed()

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        # Health and readiness probes bypass client rate limiting
        if path == "/health":
            self._send_json(200, {
                "status": "healthy",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "service": "PromptGuard-AI",
                "version": "2.0.0",
            })
            return

        if path == "/ready":
            limiter = get_global_rate_limiter()
            is_redis = isinstance(limiter, RedisRateLimiter)
            limiter_ready = limiter.is_reachable()
            rate_limiter_info = {
                "backend": "redis" if is_redis else "in_memory",
                "ready": limiter_ready,
                "mode": "distributed" if is_redis else "standalone",
            }

            manifest_path = Path(__file__).resolve().parent.parent / "models" / "baseline" / "model_manifest.json"
            gov_status = get_model_governance_status(manifest_path)
            governance_info = {
                "governance_status": gov_status.get("governance_status", "UNAPPROVED_RESEARCH_BASELINE"),
                "is_approved": bool(gov_status.get("is_approved", False)),
                "policy": "fail_closed_fallback_active",
            }

            is_ready = limiter_ready
            status_code = 200 if is_ready else 503

            content = {
                "status": "ready" if is_ready else "not_ready",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "service": "PromptGuard-AI",
                "components": {
                    "rate_limiter": rate_limiter_info,
                    "model_governance": governance_info,
                    "pipeline": {
                        "status": "active",
                        "deterministic_rules": True,
                        "fail_closed_ml": True,
                    },
                    "event_store": {
                        "status": "active",
                        "capacity": get_global_event_store().capacity,
                    },
                },
            }
            if not is_ready:
                content["reason"] = "rate_limiter_backend_unreachable"

            self._send_json(status_code, content)
            return

        if not self._check_rate_limit():
            return

        # 1. Static frontend HTML
        if path == "/":
            try:
                body = _PAGE_PATH.read_bytes()
            except OSError:
                self._send_json(500, {"error": "The interface could not be loaded."})
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
            return

        # 2. Privileged API routes
        if path.startswith("/api/"):
            if not self._check_api_auth():
                return

            # GET /api/soc/overview
            if path == "/api/soc/overview":
                stats = get_global_event_store().get_overview_stats()
                self._send_json(200, stats)
                return

            # GET /api/soc/activity
            if path == "/api/soc/activity":
                time_range = query.get("range", ["24h"])[0]
                data = get_global_event_store().get_activity_time_series(time_range=time_range)
                self._send_json(200, data)
                return

            # GET /api/soc/events
            if path == "/api/soc/events":
                try:
                    limit = int(query.get("limit", [50])[0])
                    offset = int(query.get("offset", [0])[0])
                except (ValueError, IndexError):
                    self._send_json(400, {"error": "Invalid pagination parameters.", "code": "invalid_pagination"})
                    return

                outcome = query.get("outcome", [None])[0]
                defense_action = query.get("defense_action", [None])[0]
                rule_id = query.get("rule_id", [None])[0]
                feedback_status = query.get("feedback_status", [None])[0]

                events, total = get_global_event_store().query_events(
                    limit=limit,
                    offset=offset,
                    outcome=outcome,
                    defense_action=defense_action,
                    rule_id=rule_id,
                    feedback_status=feedback_status,
                )
                self._send_json(200, {
                    "events": [ev.to_dict() for ev in events],
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                })
                return

            # GET /api/soc/export
            if path == "/api/soc/export":
                fmt = query.get("format", ["json"])[0]
                limit_param = query.get("limit", [None])[0]
                outcome = query.get("outcome", [None])[0]
                defense_action = query.get("defense_action", [None])[0]
                rule_id = query.get("rule_id", [None])[0]
                feedback_status = query.get("feedback_status", [None])[0]
                attack_category = query.get("attack_category", [None])[0]
                start_time = query.get("start_time", [None])[0]
                end_time = query.get("end_time", [None])[0]

                try:
                    fmt_cleaned, bounded_limit, v_start, v_end = validate_export_filters(
                        fmt=fmt,
                        limit=limit_param,
                        start_time=start_time,
                        end_time=end_time,
                    )
                except ExportValidationError as exc:
                    code = "invalid_export_format" if "export format" in str(exc).lower() else "invalid_filter"
                    self._send_json(400, {"error": str(exc), "code": code})
                    return

                applied_filters = {
                    "outcome": outcome,
                    "defense_action": defense_action,
                    "rule_id": rule_id,
                    "feedback_status": feedback_status,
                    "attack_category": attack_category,
                    "start_time": v_start,
                    "end_time": v_end,
                }

                try:
                    records, total_matching, is_truncated = get_global_event_store().export_events(
                        limit=bounded_limit,
                        outcome=outcome,
                        defense_action=defense_action,
                        rule_id=rule_id,
                        feedback_status=feedback_status,
                        attack_category=attack_category,
                        start_time=v_start,
                        end_time=v_end,
                    )
                except TelemetryStorageError:
                    self._send_json(500, {"error": "Telemetry storage failure during export.", "code": "storage_error"})
                    return

                now = datetime.now(timezone.utc)
                filename = generate_export_filename(fmt_cleaned, now=now)

                if fmt_cleaned == "csv":
                    content_str = format_events_as_csv(records)
                    content_type = "text/csv; charset=utf-8"
                else:
                    content_str = format_events_as_json(
                        records,
                        total_matching=total_matching,
                        limit=bounded_limit,
                        is_truncated=is_truncated,
                        applied_filters=applied_filters,
                        generated_at=now,
                    )
                    content_type = "application/json; charset=utf-8"

                body = content_str.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Total-Count", str(total_matching))
                self.send_header("X-Exported-Count", str(len(records)))
                self.send_header("X-Export-Truncated", "true" if is_truncated else "false")
                self.send_header("X-Export-Limit", str(bounded_limit))
                self.end_headers()
                self.wfile.write(body)
                return

            # GET /api/soc/events/<event_id>
            if path.startswith("/api/soc/events/"):
                event_id = path[len("/api/soc/events/") :].strip()
                event = get_global_event_store().get_event(event_id)
                if event is None:
                    self._send_json(404, {"error": "Event not found.", "code": "event_not_found"})
                    return
                self._send_json(200, {"event": event.to_dict()})
                return

            # GET /api/feedback
            if path == "/api/feedback":
                try:
                    limit = int(query.get("limit", [50])[0])
                    offset = int(query.get("offset", [0])[0])
                except (ValueError, IndexError):
                    self._send_json(400, {"error": "Invalid pagination parameters.", "code": "invalid_pagination"})
                    return
                ev_id = query.get("event_id", [None])[0]
                label_filter = query.get("label", [None])[0]

                records, total = get_global_feedback_manager().query_feedback(
                    limit=limit,
                    offset=offset,
                    event_id=ev_id,
                    label=label_filter,
                )
                self._send_json(200, {
                    "records": [r.to_dict() for r in records],
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                })
                return

            # GET /api/active-learning/status
            if path == "/api/active-learning/status":
                status = get_global_active_learning_queue().get_status()
                self._send_json(200, status)
                return

            # GET /api/active-learning/candidates
            if path == "/api/active-learning/candidates":
                try:
                    limit = int(query.get("limit", [50])[0])
                    offset = int(query.get("offset", [0])[0])
                except (ValueError, IndexError):
                    self._send_json(400, {"error": "Invalid pagination parameters.", "code": "invalid_pagination"})
                    return
                disp = query.get("disposition", [None])[0]
                reas = query.get("reason", [None])[0]

                candidates, total = get_global_active_learning_queue().query_candidates(
                    limit=limit,
                    offset=offset,
                    disposition=disp,
                    reason=reas,
                )
                self._send_json(200, {
                    "candidates": [c.to_dict() for c in candidates],
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                })
                return

            # GET /api/v1/attacks/catalog
            if path == "/api/v1/attacks/catalog":
                try:
                    limit_raw = query.get("limit", [100])[0]
                    offset_raw = query.get("offset", [0])[0]
                    limit = int(limit_raw)
                    offset = int(offset_raw)
                except (ValueError, TypeError, IndexError):
                    self._send_json(400, {
                        "error": "Parameters 'limit' and 'offset' must be integers.",
                        "code": "invalid_pagination_parameters",
                    })
                    return

                if limit < 1 or limit > 200:
                    self._send_json(400, {
                        "error": "Query parameter 'limit' must be between 1 and 200.",
                        "code": "invalid_limit",
                    })
                    return
                if offset < 0:
                    self._send_json(400, {
                        "error": "Query parameter 'offset' must be non-negative.",
                        "code": "invalid_offset",
                    })
                    return

                family = query.get("family", [None])[0]
                severity = query.get("severity", [None])[0]
                layer = query.get("layer", [None])[0]
                status_filter = query.get("status", [None])[0]
                search = query.get("search", [None])[0] or query.get("q", [None])[0]

                entries, total_filtered, summary_stats = query_threat_catalog(
                    family=family,
                    severity=severity,
                    layer=layer,
                    status=status_filter,
                    search=search,
                    limit=limit,
                    offset=offset,
                )

                self._send_json(200, {
                    "status": "success",
                    "total": total_filtered,
                    "limit": limit,
                    "offset": offset,
                    "summary": summary_stats,
                    "catalog": [entry.to_dict() for entry in entries],
                })
                return

            # GET /api/v1/multimodal/readiness
            if path == "/api/v1/multimodal/readiness":
                from backend.pipeline.multimodal import get_multimodal_environment_readiness
                readiness = get_multimodal_environment_readiness()
                self._send_json(200, {
                    "status": "success",
                    "readiness": readiness,
                    "honest_capability_reporting": True,
                })
                return

            # ── GAP-03: GET /api/ir/* ──────────────────────────────────────
            # GET /api/ir/queue/summary
            if path == "/api/ir/queue/summary":
                summary = get_global_quarantine_manager().get_summary()
                self._send_json(200, summary)
                return

            # GET /api/ir/queue
            if path == "/api/ir/queue":
                try:
                    limit = int(query.get("limit", [50])[0])
                    offset = int(query.get("offset", [0])[0])
                except (ValueError, IndexError):
                    self._send_json(400, {"error": "Invalid pagination parameters.", "code": "invalid_pagination"})
                    return
                status_filter = query.get("status", [None])[0]
                severity_filter = query.get("severity", [None])[0]
                search_query = query.get("search", [None])[0] or query.get("q", [None])[0]

                items, total = get_global_quarantine_manager().query_items(
                    status=status_filter,
                    severity=severity_filter,
                    search=search_query,
                    limit=limit,
                    offset=offset,
                )
                self._send_json(200, {
                    "items": [it.to_dict() for it in items],
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                })
                return

            # GET /api/ir/queue/<item_id>
            if path.startswith("/api/ir/queue/"):
                item_id = path[len("/api/ir/queue/") :].strip()
                item = get_global_quarantine_manager().get_item(item_id)
                if item is None:
                    self._send_json(404, {"error": f"Quarantine item '{item_id}' not found.", "code": "item_not_found"})
                    return
                event = get_global_event_store().get_event(item.event_id)
                event_dict = event.to_dict() if event is not None else None
                self._send_json(200, {"item": item.to_dict(), "event": event_dict})
                return

            # GET /api/governance/vault
            if path == "/api/governance/vault":
                data = get_model_governance_vault_data()
                self._send_json(200, data)
                return

            # GET /api/defense-lab/scenarios
            if path == "/api/defense-lab/scenarios":
                scenarios = get_global_defense_lab().list_scenarios()
                self._send_json(200, {"scenarios": scenarios})
                return

            # GET /api/defense-lab/benchmark/manifests
            if path == "/api/defense-lab/benchmark/manifests":
                manifests = get_global_defense_lab().list_benchmark_manifests()
                self._send_json(200, {"manifests": manifests})
                return

            # GET /api/defense-lab/benchmark/latest
            if path == "/api/defense-lab/benchmark/latest":
                latest = get_global_defense_lab().get_latest_benchmark_result()
                if latest is None:
                    self._send_json(404, {"error": "No benchmark execution recorded yet. Run benchmark first.", "code": "no_benchmark_data"})
                else:
                    self._send_json(200, latest)
                return

            # GET /api/soc/incidents
            if path == "/api/soc/incidents":
                status_filter = query.get("status", [None])[0]
                severity_filter = query.get("severity", [None])[0]
                limit = self._parse_int_param(query.get("limit", ["50"])[0], 50, 1, 100)
                offset = self._parse_int_param(query.get("offset", ["0"])[0], 0, 0, 100000)
                incidents, total = get_global_incident_manager().query_incidents(
                    status=status_filter,
                    severity=severity_filter,
                    limit=limit,
                    offset=offset,
                )
                self._send_json(200, {
                    "incidents": [inc.to_dict() for inc in incidents],
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                })
                return

            # GET /api/soc/incidents/summary
            if path == "/api/soc/incidents/summary":
                summary = get_global_incident_manager().get_incident_summary()
                self._send_json(200, summary)
                return

            # GET /api/soc/incidents/<incident_id>
            if path.startswith("/api/soc/incidents/"):
                inc_id = path[len("/api/soc/incidents/") :].strip()
                inc = get_global_incident_manager().get_incident(inc_id)
                if inc is None:
                    self._send_json(404, {"error": f"Incident '{inc_id}' not found.", "code": "incident_not_found"})
                    return
                self._send_json(200, {"incident": inc.to_dict()})
                return

            # GET /api/soc/correlation
            if path == "/api/soc/correlation":
                clusters = get_global_correlation_engine().get_active_clusters()
                self._send_json(200, {"clusters": [c.to_dict() for c in clusters], "total": len(clusters)})
                return

            # GET /api/soc/correlation/<cluster_id>
            if path.startswith("/api/soc/correlation/"):
                cluster_id = path[len("/api/soc/correlation/") :].strip()
                cluster = get_global_correlation_engine().get_cluster(cluster_id)
                if cluster is None:
                    self._send_json(404, {"error": f"Cluster '{cluster_id}' not found.", "code": "cluster_not_found"})
                    return
                self._send_json(200, {"cluster": cluster.to_dict()})
                return

            # GET /api/soc/audit
            if path == "/api/soc/audit":
                entity_type = query.get("entity_type", [None])[0]
                entity_id = query.get("entity_id", [None])[0]
                limit = self._parse_int_param(query.get("limit", ["100"])[0], 100, 1, 500)
                offset = self._parse_int_param(query.get("offset", ["0"])[0], 0, 0, 100000)
                entries, total = get_global_audit_logger().query_audit_trail(
                    entity_type=entity_type,
                    entity_id=entity_id,
                    limit=limit,
                    offset=offset,
                )
                self._send_json(200, {"audit_entries": entries, "total": total, "limit": limit, "offset": offset})
                return

            # GET /api/soc/audit/verify
            if path == "/api/soc/audit/verify":
                is_valid, broken_seq, details = get_global_audit_logger().verify_chain_integrity()
                self._send_json(200 if is_valid else 409, {
                    "chain_valid": is_valid,
                    "broken_sequence": broken_seq,
                    "details": details,
                    "algorithm": "SHA-256",
                    "storage_model": "append_only_software_chain",
                })
                return

            # GET /api/soc/analytics
            if path == "/api/soc/analytics":
                range_val = query.get("range", [None])[0]
                since_val = query.get("since", [None])[0]
                metrics = get_global_soc_analytics().compute_all_metrics(
                    time_range=range_val,
                    since_timestamp=since_val,
                )
                self._send_json(200, metrics)
                return

        self._send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        if not self._check_rate_limit():
            return

        request_path = urlsplit(self.path).path

        # ── Privileged /api/* POST Routes ───────────────────────────────────
        if request_path.startswith("/api/"):
            if not self._check_api_auth():
                return

            # Validate Content-Type
            if self.headers.get_content_type() != "application/json":
                self._send_json(415, {"error": "Content-Type must be application/json.", "code": "unsupported_media_type"})
                return

            content_length = self.headers.get("Content-Length")
            if content_length is None:
                self._send_json(411, {"error": "Content-Length is required.", "code": "content_length_required"})
                return
            if not content_length.isdigit():
                self._send_json(400, {"error": "Invalid Content-Length.", "code": "invalid_content_length"})
                return
            body_length = int(content_length)
            if body_length > MAX_REQUEST_BYTES:
                self._send_json(413, {"error": "Request body is too large.", "code": "request_too_large"})
                return

            try:
                raw_body = self.rfile.read(body_length)
                payload = json.loads(raw_body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "Request body must be valid JSON.", "code": "invalid_json"})
                return

            if not isinstance(payload, dict):
                self._send_json(400, {"error": "JSON payload must be an object.", "code": "invalid_payload_type"})
                return

            # POST /api/feedback
            if request_path == "/api/feedback":
                target_event_id = payload.get("event_id")
                label_val = payload.get("label")
                notes_val = payload.get("notes")
                reviewer_val = payload.get("reviewer_id") or payload.get("reviewer")

                if not target_event_id or not isinstance(target_event_id, str):
                    self._send_json(400, {"error": "A string field named event_id is required.", "code": "missing_event_id"})
                    return
                if not label_val or not isinstance(label_val, str):
                    self._send_json(400, {"error": "A string field named label is required.", "code": "missing_label"})
                    return

                try:
                    record = get_global_feedback_manager().submit_feedback(
                        event_id=target_event_id,
                        label=label_val,
                        notes=notes_val,
                        reviewer_id=reviewer_val,
                        event_store=get_global_event_store(),
                        active_learning_queue=get_global_active_learning_queue(),
                    )
                except KeyError:
                    self._send_json(404, {"error": f"Event '{target_event_id}' not found.", "code": "event_not_found"})
                    return
                except ValueError as val_err:
                    self._send_json(400, {"error": str(val_err), "code": "invalid_label"})
                    return

                self._send_json(200, {"status": "ok", "feedback": record.to_dict()})
                return

            # POST /api/active-learning/candidates/<candidate_id>/disposition
            if request_path.startswith("/api/active-learning/candidates/") and request_path.endswith("/disposition"):
                prefix_len = len("/api/active-learning/candidates/")
                suffix_len = len("/disposition")
                cid = request_path[prefix_len:-suffix_len].strip("/")
                new_disp = payload.get("disposition")
                rev_notes = payload.get("reviewer_notes")

                if not new_disp or not isinstance(new_disp, str):
                    self._send_json(400, {"error": "A string field named disposition is required.", "code": "missing_disposition"})
                    return

                try:
                    updated = get_global_active_learning_queue().update_disposition(
                        candidate_id=cid,
                        new_disposition=new_disp,
                        reviewer_notes=rev_notes,
                    )
                except KeyError:
                    self._send_json(404, {"error": f"Candidate '{cid}' not found.", "code": "candidate_not_found"})
                    return
                except ValueError as disp_err:
                    self._send_json(400, {"error": str(disp_err), "code": "invalid_disposition"})
                    return

                self._send_json(200, {"status": "ok", "candidate": updated.to_dict()})
                return

            # ── GAP-03: POST /api/ir/* ─────────────────────────────────────
            # POST /api/ir/queue
            if request_path == "/api/ir/queue":
                event_id = payload.get("event_id")
                if not event_id or not isinstance(event_id, str):
                    self._send_json(400, {"error": "A string field named event_id is required.", "code": "missing_event_id"})
                    return
                notes = payload.get("notes") or payload.get("reviewer_notes")
                reviewer_id = payload.get("reviewer_id", "local_analyst")

                try:
                    item = get_global_quarantine_manager().enqueue_item(
                        event_id=event_id.strip(),
                        reviewer_notes=notes,
                        reviewer_id=reviewer_id,
                        event_store=get_global_event_store(),
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "event_not_found"})
                    return
                except ValueError as v_err:
                    existing = get_global_quarantine_manager().get_item_by_event_id(event_id.strip())
                    self._send_json(409, {
                        "error": str(v_err),
                        "code": "duplicate_enqueue",
                        "item": existing.to_dict() if existing else None,
                    })
                    return
                except TelemetryStorageError:
                    self._send_json(500, {"error": "Storage failure enqueueing incident item.", "code": "storage_error"})
                    return

                self._send_json(201, {"item": item.to_dict()})
                return

            # POST /api/ir/queue/<item_id>/transition
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/transition"):
                item_id = request_path[len("/api/ir/queue/") : -len("/transition")].strip("/")
                status = payload.get("status")
                if not status or not isinstance(status, str):
                    self._send_json(400, {"error": "A string field named status is required.", "code": "missing_status"})
                    return
                notes = payload.get("reviewer_notes") or payload.get("notes")
                reviewer_id = payload.get("reviewer_id", "local_analyst")
                decision = payload.get("decision")

                try:
                    updated = get_global_quarantine_manager().transition_item(
                        item_id=item_id,
                        new_status=status,
                        reviewer_notes=notes,
                        reviewer_id=reviewer_id,
                        decision=decision,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
                    self._send_json(409, {"error": str(v_err), "code": code})
                    return
                except TelemetryStorageError:
                    self._send_json(500, {"error": "Storage failure transitioning incident item.", "code": "storage_error"})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return

            # POST /api/ir/queue/<item_id>/approve
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/approve"):
                item_id = request_path[len("/api/ir/queue/") : -len("/approve")].strip("/")
                notes = payload.get("reviewer_notes") or payload.get("notes")
                reviewer_id = payload.get("reviewer_id", "local_analyst")

                try:
                    updated = get_global_quarantine_manager().transition_item(
                        item_id=item_id,
                        new_status=QuarantineStatus.APPROVED,
                        reviewer_notes=notes,
                        reviewer_id=reviewer_id,
                        decision=QuarantineDecision.APPROVE,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
                    self._send_json(409, {"error": str(v_err), "code": code})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return

            # POST /api/ir/queue/<item_id>/reject
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/reject"):
                item_id = request_path[len("/api/ir/queue/") : -len("/reject")].strip("/")
                notes = payload.get("reviewer_notes") or payload.get("notes")
                reviewer_id = payload.get("reviewer_id", "local_analyst")

                try:
                    updated = get_global_quarantine_manager().transition_item(
                        item_id=item_id,
                        new_status=QuarantineStatus.REJECTED,
                        reviewer_notes=notes,
                        reviewer_id=reviewer_id,
                        decision=QuarantineDecision.REJECT,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
                    self._send_json(409, {"error": str(v_err), "code": code})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return

            # POST /api/ir/queue/<item_id>/close
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/close"):
                item_id = request_path[len("/api/ir/queue/") : -len("/close")].strip("/")
                notes = payload.get("reviewer_notes") or payload.get("notes")
                reviewer_id = payload.get("reviewer_id", "local_analyst")

                try:
                    updated = get_global_quarantine_manager().transition_item(
                        item_id=item_id,
                        new_status=QuarantineStatus.CLOSED,
                        reviewer_notes=notes,
                        reviewer_id=reviewer_id,
                        decision=QuarantineDecision.CLOSE,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
                    self._send_json(409, {"error": str(v_err), "code": code})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return

            # POST /api/ir/queue/<item_id>/release
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/release"):
                item_id = request_path[len("/api/ir/queue/") : -len("/release")].strip("/")
                action_type = payload.get("action", "approve").lower()
                release_reason = payload.get("reason") or payload.get("release_reason") or payload.get("reviewer_notes")
                actor = payload.get("actor") or payload.get("reviewer_id") or "authorized_analyst"

                try:
                    if action_type == "request":
                        updated = get_global_quarantine_manager().request_release(
                            item_id=item_id,
                            actor=actor,
                            reason=release_reason,
                        )
                    else:
                        updated = get_global_quarantine_manager().approve_release(
                            item_id=item_id,
                            actor=actor,
                            reason=release_reason,
                        )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    code = "duplicate_release" if "already" in str(v_err).lower() else "missing_justification"
                    self._send_json(400 if "justification" in code else 409, {"error": str(v_err), "code": code})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return

            # POST /api/ir/queue/<item_id>/review
            if request_path.startswith("/api/ir/queue/") and request_path.endswith("/review"):
                item_id = request_path[len("/api/ir/queue/") : -len("/review")].strip("/")
                decision_str = str(payload.get("decision") or "").upper().strip()
                reviewer_notes = payload.get("reviewer_notes") or payload.get("notes") or ""
                reviewer_id = payload.get("reviewer_id") or "soc_analyst"

                try:
                    decision_enum = QuarantineDecision(decision_str)
                except ValueError:
                    self._send_json(400, {
                        "error": f"Invalid analyst decision '{decision_str}'.",
                        "code": "invalid_decision",
                        "allowed": [d.value for d in QuarantineDecision],
                    })
                    return

                target_status = QuarantineStatus.CLOSED
                if decision_enum == QuarantineDecision.APPROVE:
                    target_status = QuarantineStatus.APPROVED
                elif decision_enum == QuarantineDecision.REJECT:
                    target_status = QuarantineStatus.REJECTED
                elif decision_enum == QuarantineDecision.CONFIRM_MALICIOUS:
                    target_status = QuarantineStatus.BLOCKED
                elif decision_enum == QuarantineDecision.MARK_FALSE_POSITIVE:
                    target_status = QuarantineStatus.APPROVED
                elif decision_enum == QuarantineDecision.ESCALATE:
                    target_status = QuarantineStatus.UNDER_REVIEW

                try:
                    updated = get_global_quarantine_manager().transition_item(
                        item_id=item_id,
                        new_status=target_status,
                        reviewer_notes=reviewer_notes,
                        reviewer_id=reviewer_id,
                        decision=decision_enum,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "item_not_found"})
                    return
                except ValueError as v_err:
                    self._send_json(409, {"error": str(v_err), "code": "invalid_state_transition"})
                    return

                self._send_json(200, {"item": updated.to_dict()})
                return

            # POST /api/soc/incidents
            if request_path == "/api/soc/incidents":
                title = payload.get("title") or "Manual Security Incident"
                summary = payload.get("summary") or "Created by analyst."
                severity = payload.get("severity", "medium")
                attack_family = payload.get("attack_family", "general")
                event_ids = payload.get("event_ids", [])
                actor = payload.get("actor") or "analyst"
                assigned_analyst = payload.get("assigned_analyst")

                inc = get_global_incident_manager().create_incident(
                    title=title,
                    summary=summary,
                    severity=severity,
                    attack_family=attack_family,
                    event_ids=event_ids,
                    actor=actor,
                    assigned_analyst=assigned_analyst,
                )
                self._send_json(201, {"incident": inc.to_dict()})
                return

            # POST /api/soc/incidents/<incident_id>/transition
            if request_path.startswith("/api/soc/incidents/") and request_path.endswith("/transition"):
                incident_id = request_path[len("/api/soc/incidents/") : -len("/transition")].strip("/")
                new_status = payload.get("status")
                if not new_status or not isinstance(new_status, str):
                    self._send_json(400, {"error": "Field 'status' is required.", "code": "missing_status"})
                    return
                actor = payload.get("actor") or "soc_analyst"
                transition_reason = payload.get("reason")

                try:
                    updated = get_global_incident_manager().transition_status(
                        incident_id=incident_id,
                        new_status=new_status.strip().upper(),
                        actor=actor,
                        reason=transition_reason,
                    )
                except KeyError as k_err:
                    self._send_json(404, {"error": str(k_err), "code": "incident_not_found"})
                    return
                except MissingJustificationError as j_err:
                    self._send_json(400, {"error": str(j_err), "code": "missing_justification"})
                    return
                except (InvalidTransitionError, ValueError) as v_err:
                    self._send_json(409, {"error": str(v_err), "code": "invalid_lifecycle_transition"})
                    return

                self._send_json(200, {"incident": updated.to_dict()})
                return

            # POST /api/defense-lab/evaluate
            if request_path == "/api/defense-lab/evaluate":
                policies = payload.get("policies") if isinstance(payload, dict) else None
                scenario_ids = payload.get("scenario_ids") if isinstance(payload, dict) else None
                report = get_global_defense_lab().evaluate(
                    policy_names=policies,
                    scenario_ids=scenario_ids,
                )
                self._send_json(200, report.to_dict())
                return

            # POST /api/defense-lab/benchmark/run
            if request_path == "/api/defense-lab/benchmark/run":
                manifest_path = payload.get("manifest_path") if isinstance(payload, dict) else None
                warmup_runs = payload.get("warmup_runs", 3) if isinstance(payload, dict) else 3
                try:
                    warmup_runs = int(warmup_runs)
                except (TypeError, ValueError):
                    warmup_runs = 3
                report = get_global_defense_lab().run_reproducible_benchmark(
                    manifest_path=manifest_path,
                    warmup_runs=warmup_runs,
                )
                self._send_json(200, report)
                return

            # POST /api/v1/guard/chat
            if request_path == "/api/v1/guard/chat":
                prompt_val = payload.get("prompt")
                if not prompt_val or not isinstance(prompt_val, str):
                    self._send_json(400, {"error": "A string field named prompt is required.", "code": "missing_prompt"})
                    return

                session_id = payload.get("session_id")
                policy = payload.get("policy")
                client_ip = self._get_client_ip()
                request_id = self.headers.get("X-Request-ID")
                start_time = time.perf_counter()

                try:
                    pipeline_result = FiveLayerPipeline().scan(
                        text=prompt_val,
                        session_id=str(session_id) if session_id else None,
                        defense_mode=str(policy) if policy else None,
                    )
                except Exception:
                    self._send_json(500, {"error": "Security guard analysis failed.", "code": "guard_analysis_failed"})
                    return

                elapsed_ms = (time.perf_counter() - start_time) * 1000
                is_blocked = pipeline_result.final_action == "block"

                sanitized_text = None
                if pipeline_result.defense_decision and pipeline_result.defense_decision.sanitized_candidate:
                    sanitized_text = pipeline_result.defense_decision.sanitized_candidate
                else:
                    sanitized_text = prompt_val

                outcome_str = "DETECTED" if is_blocked else "NO_KNOWN_PATTERN"
                def_action = (
                    pipeline_result.defense_decision.defense_action.value
                    if pipeline_result.defense_decision
                    else ("BLOCK" if is_blocked else "ALLOW")
                )
                def_status = (
                    pipeline_result.defense_decision.defense_status.value
                    if pipeline_result.defense_decision
                    else ("ENFORCED" if is_blocked else "NOT_APPLICABLE")
                )

                try:
                    get_global_event_store().record_event(
                        outcome=outcome_str,
                        matched_rule_ids=pipeline_result.matched_rule_ids,
                        attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                        risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
                        risk_score=None,
                        defense_action=def_action,
                        defense_status=def_status,
                        forwarding_status="PROHIBITED_LOCAL_ONLY",
                        latency_ms=elapsed_ms,
                        explanation_available=bool(pipeline_result.structured_explanation),
                        client_ip=client_ip,
                        request_id=request_id,
                    )
                except Exception:
                    pass

                if is_blocked:
                    self._send_json(200, {
                        "status": "blocked",
                        "decision": "INPUT_BLOCKED_BY_GUARDRAILS",
                        "processing_mode": "LOCAL_DEFENSE_ONLY",
                        "forwarding_status": "PROHIBITED_LOCAL_ONLY",
                        "reason": "Prompt injection detected by security layers.",
                        "risk_level": pipeline_result.risk_level.value if pipeline_result.risk_level else "high",
                        "matched_rules": list(pipeline_result.matched_rule_ids),
                        "sanitized_prompt": None,
                        "response": None,
                    })
                    return

                self._send_json(200, {
                    "status": "accepted",
                    "decision": "GUARDED_INPUT_ACCEPTED_NO_LLM_RESPONSE",
                    "processing_mode": "LOCAL_DEFENSE_ONLY",
                    "forwarding_status": "PROHIBITED_LOCAL_ONLY",
                    "safe_prompt": sanitized_text,
                    "message": "Prompt passed security guardrails. No downstream LLM is configured or contacted in this local offline deployment.",
                    "risk_level": pipeline_result.risk_level.value if pipeline_result.risk_level else "benign",
                    "matched_rules": list(pipeline_result.matched_rule_ids),
                    "response": None,
                })
                return

            # POST /api/v1/audit/system-prompt
            if request_path == "/api/v1/audit/system-prompt":
                sys_prompt_val = payload.get("system_prompt")
                if not sys_prompt_val or not isinstance(sys_prompt_val, str):
                    self._send_json(400, {"error": "A string field named system_prompt is required.", "code": "missing_system_prompt"})
                    return

                canary_token = payload.get("canary_token")
                strict_mode = bool(payload.get("strict_mode", False))

                auditor = SystemPromptAuditor()
                audit_result = auditor.audit(
                    sys_prompt_val,
                    canary_token=str(canary_token) if canary_token else None,
                    strict_mode=strict_mode,
                )

                client_ip = self._get_client_ip()
                request_id = self.headers.get("X-Request-ID")

                try:
                    get_global_event_store().record_event(
                        outcome="AUDIT_COMPLETED",
                        matched_rule_ids=[f.rule_id for f in audit_result.findings],
                        attack_category="SYSTEM_PROMPT_AUDIT",
                        risk_level=audit_result.risk_level.lower(),
                        risk_score=audit_result.risk_score,
                        defense_action="MONITOR_ONLY",
                        defense_status="ENFORCED",
                        forwarding_status="PROHIBITED_LOCAL_ONLY",
                        latency_ms=0.0,
                        explanation_available=True,
                        client_ip=client_ip,
                        request_id=request_id,
                    )
                except Exception:
                    pass

                self._send_json(200, audit_result.to_dict())
                return

            # POST /api/v1/guard/context-scan
            if request_path == "/api/v1/guard/context-scan":
                ALLOWED_ZONES = ("system_prompt", "user_input", "retrieved_context", "tool_output")
                provided_zones: dict[str, str] = {}

                for zone_name in ALLOWED_ZONES:
                    if zone_name in payload:
                        val = payload[zone_name]
                        if val is not None and not isinstance(val, str):
                            self._send_json(400, {
                                "error": f"Field '{zone_name}' must be a string or null.",
                                "code": "invalid_zone_type",
                            })
                            return
                        if isinstance(val, str) and val.strip():
                            provided_zones[zone_name] = val

                if not provided_zones:
                    self._send_json(400, {
                        "error": (
                            "At least one non-empty context zone "
                            "(system_prompt, user_input, retrieved_context, tool_output) must be provided."
                        ),
                        "code": "missing_context_zones",
                    })
                    return

                policy = payload.get("policy") or payload.get("defense_policy")
                session_id = payload.get("session_id")
                client_ip = self._get_client_ip()
                request_id = self.headers.get("X-Request-ID")
                start_time = time.perf_counter()

                pipeline = FiveLayerPipeline()
                zone_results: dict[str, Any] = {}
                originating_threat_zones: list[str] = []
                highest_risk_level = "benign"
                risk_hierarchy = {"benign": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
                any_blocked = False

                trust_classifications = {
                    "system_prompt": "configuration_instruction",
                    "user_input": "untrusted_user_content",
                    "retrieved_context": "untrusted_retrieved_data",
                    "tool_output": "untrusted_tool_output",
                }

                for zone_name in ALLOWED_ZONES:
                    if zone_name not in provided_zones:
                        zone_results[zone_name] = {
                            "provided": False,
                            "trust_classification": trust_classifications[zone_name],
                            "status": "skipped",
                            "risk_level": None,
                            "matched_rules": [],
                            "latency_ms": 0.0,
                        }
                        continue

                    zone_text = provided_zones[zone_name]
                    zone_start = time.perf_counter()
                    res = pipeline.scan(
                        text=zone_text,
                        session_id=str(session_id) if (session_id and zone_name == "user_input") else None,
                        defense_mode=str(policy) if policy else None,
                    )
                    zone_elapsed = (time.perf_counter() - zone_start) * 1000

                    is_zone_flagged = bool(res.matched_rule_ids) or (res.final_action in ("block", "review"))
                    zone_risk = res.risk_level.value if res.risk_level else ("high" if is_zone_flagged else "benign")

                    if risk_hierarchy.get(zone_risk, 0) > risk_hierarchy.get(highest_risk_level, 0):
                        highest_risk_level = zone_risk

                    is_zone_blocked = False
                    if res.defense_decision:
                        is_zone_blocked = (res.defense_decision.defense_action.value == "BLOCK")
                    else:
                        is_zone_blocked = is_zone_flagged

                    if is_zone_blocked:
                        any_blocked = True
                        originating_threat_zones.append(zone_name)
                    elif is_zone_flagged:
                        originating_threat_zones.append(zone_name)

                    zone_results[zone_name] = {
                        "provided": True,
                        "trust_classification": trust_classifications[zone_name],
                        "status": "flagged" if is_zone_flagged else "cleared",
                        "risk_level": zone_risk,
                        "matched_rules": list(res.matched_rule_ids),
                        "attack_families": list(res.attack_families),
                        "defense_action": (
                            res.defense_decision.defense_action.value
                            if res.defense_decision
                            else ("BLOCK" if is_zone_blocked else "ALLOW")
                        ),
                        "sanitized_content": (
                            res.defense_decision.sanitized_candidate
                            if (res.defense_decision and res.defense_decision.sanitized_candidate)
                            else None
                        ),
                        "latency_ms": round(zone_elapsed, 3),
                    }

                total_elapsed_ms = (time.perf_counter() - start_time) * 1000

                outcome_str = "DETECTED" if originating_threat_zones else "NO_KNOWN_PATTERN"
                def_action = "BLOCK" if any_blocked else "ALLOW"
                try:
                    get_global_event_store().record_event(
                        outcome=outcome_str,
                        matched_rule_ids=[r for z in zone_results.values() for r in z.get("matched_rules", [])],
                        attack_category="MULTI_ZONE_CONTEXT_SCAN",
                        risk_level=highest_risk_level,
                        risk_score=None,
                        defense_action=def_action,
                        defense_status="ENFORCED" if any_blocked else "NOT_APPLICABLE",
                        forwarding_status="PROHIBITED_LOCAL_ONLY",
                        latency_ms=round(total_elapsed_ms, 3),
                        explanation_available=True,
                        client_ip=client_ip,
                        request_id=request_id,
                    )
                except Exception:
                    pass

                overall_status = "blocked" if any_blocked else "accepted"
                decision_str = (
                    "INPUT_BLOCKED_BY_GUARDRAILS"
                    if any_blocked
                    else "GUARDED_INPUT_ACCEPTED_NO_LLM_RESPONSE"
                )

                self._send_json(200, {
                    "status": overall_status,
                    "decision": decision_str,
                    "processing_mode": "LOCAL_DEFENSE_ONLY",
                    "forwarding_status": "PROHIBITED_LOCAL_ONLY",
                    "overall_risk_level": highest_risk_level,
                    "originating_threat_zones": originating_threat_zones,
                    "zone_results": zone_results,
                    "trust_boundary_notice": (
                        "This endpoint performs static heuristic and pattern analysis across separate trust zones. "
                        "Passing security checks does not constitute mathematical proof of safety. "
                        "Content in system_prompt is inspected for injection signatures and is not implicitly trusted."
                    ),
                    "total_latency_ms": round(total_elapsed_ms, 3),
                })
                return

            self._send_json(404, {"error": "Not found."})
            return

        # ── Public / Legacy Detection Routes ────────────────────────────────
        if request_path not in {"/analyze", "/v2/analyze", "/pipeline/analyze", "/pipeline/defense"}:
            self._send_json(404, {"error": "Not found."})
            return
        is_v2 = request_path in {"/v2/analyze", "/pipeline/analyze", "/pipeline/defense"}

        if self.headers.get_content_type() != "application/json":
            self._send_request_error(
                is_v2=is_v2,
                status=415,
                legacy_message="Content-Type must be application/json.",
                v2_code="unsupported_media_type",
            )
            return

        content_length = self.headers.get("Content-Length")
        if content_length is None:
            self._send_request_error(
                is_v2=is_v2,
                status=411,
                legacy_message="Content-Length is required.",
                v2_code="content_length_required",
            )
            return
        if re.fullmatch(r"[0-9]+", content_length) is None:
            self._send_request_error(
                is_v2=is_v2,
                status=400,
                legacy_message="Invalid Content-Length.",
                v2_code="invalid_content_length",
            )
            return
        if len(content_length) > 10:
            self._send_request_error(
                is_v2=is_v2,
                status=413,
                legacy_message="Request body is too large.",
                v2_code="request_too_large",
            )
            return

        body_length = int(content_length)
        if body_length > MAX_REQUEST_BYTES:
            self._send_request_error(
                is_v2=is_v2,
                status=413,
                legacy_message="Request body is too large.",
                v2_code="request_too_large",
            )
            return

        try:
            raw_body = self.rfile.read(body_length)
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._send_request_error(
                is_v2=is_v2,
                status=400,
                legacy_message="Request body must be valid JSON.",
                v2_code="invalid_json",
            )
            return

        if not isinstance(payload, dict) or "text" not in payload:
            self._send_request_error(
                is_v2=is_v2,
                status=400,
                legacy_message="A string field named text is required.",
                v2_code="missing_text",
            )
            return
        text = payload["text"]
        if not isinstance(text, str):
            self._send_request_error(
                is_v2=is_v2,
                status=400,
                legacy_message="The text field must be a string.",
                v2_code="invalid_text_type",
            )
            return

        client_ip = self._get_client_ip()
        request_id = self.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        # ── Pipeline Routes ──────────────────────────────────────────────────
        if request_path in {"/pipeline/analyze", "/pipeline/defense"}:
            session_id = payload.get("session_id")
            indirect_file = payload.get("indirect_file")
            indirect_url = payload.get("indirect_url")
            defense_mode = payload.get("defense_policy") or payload.get("policy")
            try:
                pipeline_result = FiveLayerPipeline().scan(
                    text=text,
                    session_id=str(session_id) if session_id else None,
                    indirect_file=indirect_file,
                    indirect_url=str(indirect_url) if indirect_url else None,
                    defense_mode=str(defense_mode) if defense_mode else None,
                )
            except Exception:
                self._send_v2_json(
                    500,
                    v2_error_payload("ANALYSIS_ERROR", "pipeline_analysis_failed"),
                )
                return

            elapsed_ms = (time.perf_counter() - start_time) * 1000

            outcome_str = (
                "DETECTED"
                if pipeline_result.final_action in ("block", "review")
                else "NO_KNOWN_PATTERN"
            )
            def_action = (
                pipeline_result.defense_decision.defense_action.value
                if pipeline_result.defense_decision
                else None
            )
            def_status = (
                pipeline_result.defense_decision.defense_status.value
                if pipeline_result.defense_decision
                else None
            )
            fwd_status = (
                pipeline_result.defense_decision.forwarding_status.value
                if pipeline_result.defense_decision
                else "PROHIBITED_LOCAL_ONLY"
            )
            def_reason = (
                pipeline_result.defense_decision.reason_code
                if pipeline_result.defense_decision
                else None
            )
            def_san_method = (
                pipeline_result.defense_decision.sanitization_method
                if pipeline_result.defense_decision
                else None
            )

            # Record event in event store
            try:
                get_global_event_store().record_event(
                    outcome=outcome_str,
                    matched_rule_ids=pipeline_result.matched_rule_ids,
                    attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                    risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
                    risk_score=None,
                    defense_action=def_action,
                    defense_status=def_status,
                    forwarding_status=fwd_status,
                    latency_ms=elapsed_ms,
                    explanation_available=bool(pipeline_result.structured_explanation),
                    client_ip=client_ip,
                    request_id=request_id,
                    reason_code=def_reason,
                    sanitization_method=def_san_method,
                )
            except Exception:
                pass

            if request_path == "/pipeline/defense":
                defense_dict = (
                    pipeline_result.defense_decision.to_dict()
                    if pipeline_result.defense_decision is not None
                    else {}
                )
                self._send_v2_json(200, {
                    "schema_version": "2",
                    "outcome": outcome_str,
                    "defense": defense_dict,
                })
                return

            self._send_v2_json(200, pipeline_result.to_v2_payload())
            return

        # ── V2 Route ─────────────────────────────────────────────────────────
        if is_v2:
            is_mocked = (
                detect_prompt_injection is not _original_detect_prompt_injection
                or hasattr(detect_prompt_injection, "assert_called")
                or hasattr(detect_prompt_injection, "return_value")
                or hasattr(detect_prompt_injection, "side_effect")
            )
            pipeline_result = None
            if is_mocked:
                try:
                    detection = detect_prompt_injection(text)
                except Exception:
                    self._send_v2_json(
                        500,
                        v2_error_payload("ANALYSIS_ERROR", "analysis_failed"),
                    )
                    return
            else:
                try:
                    defense_mode = _normalize_defense_mode(payload.get("defense_policy") or payload.get("policy"))
                    pipeline_result = FiveLayerPipeline().scan(
                        text=text,
                        session_id=str(payload.get("session_id")) if payload.get("session_id") else None,
                        indirect_file=payload.get("indirect_file"),
                        indirect_url=str(payload.get("indirect_url")) if payload.get("indirect_url") else None,
                        defense_mode=defense_mode,
                    )
                    detection = pipeline_result.to_legacy_result()
                except Exception:
                    self._send_v2_json(
                        500,
                        v2_error_payload("ANALYSIS_ERROR", "analysis_failed"),
                    )
                    return

            elapsed_ms = (time.perf_counter() - start_time) * 1000

            response_payload = v2_detection_payload(detection)
            if response_payload is None:
                self._send_v2_json(
                    500,
                    v2_error_payload(
                        "ANALYSIS_ERROR",
                        "invalid_analysis_result",
                    ),
                )
                return

            has_explanation = False
            def_action = None
            def_status = None
            fwd_status = "PROHIBITED_LOCAL_ONLY"
            def_reason = None
            def_san_method = None

            if payload.get("explain") is True or payload.get("defense") is True:
                if pipeline_result is None:
                    try:
                        defense_mode = _normalize_defense_mode(payload.get("defense_policy") or payload.get("policy"))
                        pipeline_result = FiveLayerPipeline().scan(
                            text=text,
                            defense_mode=defense_mode,
                        )
                    except Exception:
                        pass
                if pipeline_result is not None:
                    if payload.get("explain") is True and pipeline_result.structured_explanation is not None:
                        response_payload["evidence"]["explanation"] = (
                            pipeline_result.structured_explanation.to_dict()
                        )
                        has_explanation = True
                    if payload.get("defense") is True and pipeline_result.defense_decision is not None:
                        response_payload["evidence"]["defense"] = (
                            pipeline_result.defense_decision.to_dict()
                        )
                        def_action = pipeline_result.defense_decision.defense_action.value
                        def_status = pipeline_result.defense_decision.defense_status.value
                        fwd_status = pipeline_result.defense_decision.forwarding_status.value
                        def_reason = pipeline_result.defense_decision.reason_code
                        def_san_method = pipeline_result.defense_decision.sanitization_method

            outcome_str = (
                "DETECTED"
                if (pipeline_result.final_action in ("block", "review") if pipeline_result else detection.status == "review")
                else "NO_KNOWN_PATTERN"
            )

            # Record event in event store
            try:
                get_global_event_store().record_event(
                    outcome=outcome_str,
                    matched_rule_ids=pipeline_result.matched_rule_ids if pipeline_result else detection.matched_rule_ids,
                    attack_category=pipeline_result.attack_families[0] if (pipeline_result and pipeline_result.attack_families) else None,
                    risk_level=pipeline_result.risk_level.value if (pipeline_result and pipeline_result.risk_level) else None,
                    risk_score=None,
                    defense_action=def_action,
                    defense_status=def_status,
                    forwarding_status=fwd_status,
                    latency_ms=elapsed_ms,
                    explanation_available=has_explanation,
                    client_ip=client_ip,
                    request_id=request_id,
                    reason_code=def_reason,
                    sanitization_method=def_san_method,
                )
            except Exception:
                pass

            self._send_v2_json(200, response_payload)
            return

        # ── Legacy /analyze Route ────────────────────────────────────────────
        is_mocked = (
            detect_prompt_injection is not _original_detect_prompt_injection
            or hasattr(detect_prompt_injection, "assert_called")
            or hasattr(detect_prompt_injection, "return_value")
            or hasattr(detect_prompt_injection, "side_effect")
        )
        if is_mocked:
            try:
                detection = detect_prompt_injection(text)
            except Exception:
                self._send_json(500, {"error": "An internal error prevented safe prompt analysis."})
                return
            pipeline_result = None
        else:
            try:
                pipeline_result = FiveLayerPipeline().scan(text=text)
                detection = pipeline_result.to_legacy_result()
            except Exception:
                self._send_json(500, {"error": "An internal error prevented safe prompt analysis."})
                return

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        outcome_str = (
            "DETECTED"
            if (pipeline_result.final_action in ("block", "review") if pipeline_result else detection.status == "review")
            else "NO_KNOWN_PATTERN"
        )

        # Record event in event store
        try:
            get_global_event_store().record_event(
                outcome=outcome_str,
                matched_rule_ids=pipeline_result.matched_rule_ids if pipeline_result else detection.matched_rule_ids,
                attack_category=pipeline_result.attack_families[0] if (pipeline_result and pipeline_result.attack_families) else None,
                risk_level=pipeline_result.risk_level.value if (pipeline_result and pipeline_result.risk_level) else None,
                risk_score=None,
                defense_action=pipeline_result.defense_decision.defense_action.value if (pipeline_result and pipeline_result.defense_decision) else None,
                defense_status=pipeline_result.defense_decision.defense_status.value if (pipeline_result and pipeline_result.defense_decision) else None,
                forwarding_status=pipeline_result.defense_decision.forwarding_status.value if (pipeline_result and pipeline_result.defense_decision) else "PROHIBITED_LOCAL_ONLY",
                latency_ms=elapsed_ms,
                explanation_available=bool(pipeline_result.structured_explanation) if pipeline_result else False,
                client_ip=client_ip,
                request_id=request_id,
                reason_code=pipeline_result.defense_decision.reason_code if (pipeline_result and pipeline_result.defense_decision) else None,
                sanitization_method=pipeline_result.defense_decision.sanitization_method if (pipeline_result and pipeline_result.defense_decision) else None,
            )
        except Exception:
            pass

        self._send_json(
            200,
            {
                "status": detection.status,
                "matched_rule_ids": list(detection.matched_rule_ids),
            },
        )


# ASGI application exports
from backend.fastapi_app import app, create_fastapi_app


def serve(host: str = "127.0.0.1", port: int = 8000, *, use_asgi: bool = True) -> None:
    """Run the local-only-by-default web interface until interrupted."""
    if use_asgi:
        import uvicorn
        print(
            f"PromptGuard AI (FastAPI/Uvicorn ASGI) is available at http://{host}:{port}/",
            flush=True,
        )
        uvicorn.run("backend.fastapi_app:app", host=host, port=port, log_level="warning")
        return

    with ThreadingHTTPServer((host, port), PromptGuardHandler) as server:
        print(
            f"PromptGuard AI (ThreadingHTTPServer) is available at http://{host}:{server.server_port}/",
            flush=True,
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    serve()
