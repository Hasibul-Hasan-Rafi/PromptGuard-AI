"""Secure SOC Telemetry Export Service for PromptGuard-AI (GAP-02).

Provides RFC 4180 compliant CSV and stable schema JSON exports of persistent
SOC telemetry from the authoritative SQLite database.
- Strictly enforces field allowlist.
- Strictly neutralizes CSV formula injection (DDE attacks).
- Guarantees zero leakage of raw prompts, credentials, or internal secrets.
- Parameterized SQLite queries with limit bounding.
- Explicit truncation indicators.
- Read-only execution: zero mutations to database, feedback, or model state.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
import os
from typing import Any

from backend.pipeline.telemetry_db import _sanitize_string_value

# Configurable export limits
DEFAULT_EXPORT_LIMIT = 1000
MAX_EXPORT_LIMIT = int(os.environ.get("PROMPTGUARD_EXPORT_MAX_LIMIT", "10000"))

# Explicit allowlist of exportable fields - NO raw prompts, secrets, or internal DB columns
EXPORT_FIELD_ALLOWLIST: tuple[str, ...] = (
    "event_id",
    "timestamp",
    "request_id",
    "outcome",
    "matched_rule_ids",
    "attack_category",
    "risk_level",
    "risk_score",
    "defense_action",
    "defense_status",
    "forwarding_status",
    "latency_ms",
    "explanation_available",
    "feedback_status",
    "reason_code",
    "sanitization_method",
)

# Spreadsheet formula trigger characters (CSV Injection / DDE protection)
FORMULA_PREFIXES: tuple[str, ...] = ("=", "+", "-", "@", "\t", "\r")


class ExportValidationError(ValueError):
    """Raised when an export parameter or filter is invalid."""


def sanitize_csv_cell(value: Any) -> str:
    """Sanitize cell value against spreadsheet formula injection (CSV/DDE injection).

    Any cell value starting with `=`, `+`, `-`, `@`, tab, or CR is prefixed with a single quote
    `'` so that spreadsheet applications (Excel, LibreOffice Calc, Google Sheets) treat the
    content strictly as text and do not execute embedded formulas or DDE commands.
    """
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        val_str = str(value)
        # Even numeric strings starting with '+' or '-' can trigger formula evaluation in some apps
        if val_str.startswith(("-", "+")):
            return f"'{val_str}"
        return val_str

    val_str = str(value)
    # Check leading non-space characters
    stripped = val_str.lstrip(" ")
    if stripped.startswith(FORMULA_PREFIXES):
        return f"'{val_str}"
    return val_str


def validate_iso_timestamp(ts_str: str, param_name: str) -> str:
    """Validate that timestamp string is a valid ISO-8601 formatted datetime."""
    cleaned = ts_str.strip()
    try:
        # Accepts '2026-11-01T00:00:00Z', '2026-11-01T00:00:00+00:00', etc.
        datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except (ValueError, TypeError) as exc:
        raise ExportValidationError(
            f"Invalid {param_name} format: must be valid ISO-8601 timestamp (e.g. 2026-11-01T00:00:00Z)."
        ) from exc
    return cleaned


def validate_export_filters(
    *,
    fmt: str,
    limit: int | str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
) -> tuple[str, int, str | None, str | None]:
    """Validate and normalize export format, bounded limit, and timestamp filters.

    Returns:
        (normalized_format, bounded_limit, validated_start_time, validated_end_time)
    """
    fmt_cleaned = str(fmt).strip().lower()
    if fmt_cleaned not in ("csv", "json"):
        raise ExportValidationError(
            f"Invalid export format '{fmt}'. Supported formats: csv, json."
        )

    bounded_limit = DEFAULT_EXPORT_LIMIT
    if limit is not None:
        try:
            parsed_limit = int(limit)
            if parsed_limit <= 0:
                raise ExportValidationError("Export limit must be a positive integer greater than zero.")
            bounded_limit = min(parsed_limit, MAX_EXPORT_LIMIT)
        except (ValueError, TypeError) as exc:
            if isinstance(exc, ExportValidationError):
                raise
            raise ExportValidationError(f"Invalid limit '{limit}': must be an integer.") from exc

    validated_start: str | None = None
    if start_time:
        validated_start = validate_iso_timestamp(start_time, "start_time")

    validated_end: str | None = None
    if end_time:
        validated_end = validate_iso_timestamp(end_time, "end_time")

    if validated_start and validated_end and validated_start > validated_end:
        raise ExportValidationError("start_time cannot be greater than end_time.")

    return fmt_cleaned, bounded_limit, validated_start, validated_end


def generate_export_filename(fmt: str, now: datetime | None = None) -> str:
    """Generate safe, standards-compliant download filename with timestamp."""
    if now is None:
        now = datetime.now(timezone.utc)
    ts_str = now.strftime("%Y%m%d_%H%M%SZ")
    ext = "csv" if fmt.lower() == "csv" else "json"
    return f"promptguard_soc_telemetry_{ts_str}.{ext}"


def project_export_record(row_dict: dict[str, Any]) -> dict[str, Any]:
    """Project a database row strictly onto the allowlisted export fields with defense-in-depth sanitization."""
    projected: dict[str, Any] = {}
    for field in EXPORT_FIELD_ALLOWLIST:
        val = row_dict.get(field)
        if val is None:
            projected[field] = None
        elif field == "explanation_available":
            projected[field] = bool(val)
        elif field == "matched_rule_ids":
            if isinstance(val, str):
                try:
                    parsed = json.loads(val)
                    projected[field] = parsed if isinstance(parsed, list) else [val]
                except (json.JSONDecodeError, TypeError):
                    projected[field] = [val] if val else []
            elif isinstance(val, (list, tuple)):
                projected[field] = list(val)
            else:
                projected[field] = []
        elif field in ("risk_score", "latency_ms"):
            try:
                projected[field] = float(val) if val is not None else None
            except (ValueError, TypeError):
                projected[field] = None
        elif isinstance(val, str):
            # Run defense-in-depth string value sanitizer against sensitive tokens
            projected[field] = _sanitize_string_value(val, max_len=500)
        else:
            projected[field] = val

    return projected


def format_events_as_json(
    events: list[dict[str, Any]],
    *,
    total_matching: int,
    limit: int,
    is_truncated: bool,
    applied_filters: dict[str, Any],
    generated_at: datetime | None = None,
) -> str:
    """Format projected events into a stable, documented JSON export schema with explicit metadata."""
    if generated_at is None:
        generated_at = datetime.now(timezone.utc)

    # Sanitize applied filters for metadata (no passwords or sensitive data)
    safe_filters: dict[str, Any] = {}
    for k, v in applied_filters.items():
        if v is not None and str(v).strip():
            safe_filters[str(k)] = str(v)

    payload = {
        "schema_version": "1.0",
        "export_metadata": {
            "generated_at": generated_at.isoformat(),
            "format": "json",
            "total_matching": total_matching,
            "exported_count": len(events),
            "limit": limit,
            "is_truncated": is_truncated,
            "applied_filters": safe_filters,
        },
        "events": events,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_events_as_csv(events: list[dict[str, Any]]) -> str:
    """Format projected events into RFC 4180 compliant CSV with formula-injection neutralization."""
    output = io.StringIO()
    writer = csv.writer(output, dialect="excel", quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")

    # Header row matching the field allowlist
    writer.writerow(EXPORT_FIELD_ALLOWLIST)

    for ev in events:
        row: list[str] = []
        for field in EXPORT_FIELD_ALLOWLIST:
            val = ev.get(field)
            if val is None:
                row.append("")
            elif field == "matched_rule_ids":
                if isinstance(val, list):
                    # Join rule IDs with semicolon for CSV readability
                    joined_rules = ";".join(str(r) for r in val)
                    row.append(sanitize_csv_cell(joined_rules))
                else:
                    row.append(sanitize_csv_cell(val))
            elif field == "explanation_available":
                row.append("true" if val else "false")
            else:
                row.append(sanitize_csv_cell(val))
        writer.writerow(row)

    return output.getvalue()

