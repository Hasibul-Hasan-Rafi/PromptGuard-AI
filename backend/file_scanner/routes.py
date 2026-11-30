"""Dashboard & Chrome Extension REST API Endpoints for File Security & Prompt Injection Scanner.

Module: backend/file_scanner/routes.py
Endpoints:
- POST /api/scan/file: Multipart upload and full security analysis (supports 100 MB streaming).
- GET /api/scan/file/stats: Session scan statistics and recent scans log.
- GET /api/scan/file/supported: Supported format matrix and safety constraints.
- POST /api/extension/scan-file: Dual-auth (API key or localhost) multipart upload for Chrome Extension.
- POST /api/extension/scan-local-download: Loopback-only exact disk file scanner for MV3 downloads.
- GET /api/extension/report/{scan_id}: Cached forensic dossier retrieval for Web Console deep links.
"""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import logging
import math
import os
import re
import secrets
import tempfile
import threading
import time
from typing import Any

from fastapi import APIRouter, File, Form, Header, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from backend.developer.keys import (
    get_tiered_rate_limiter,
    record_api_key_usage,
    verify_api_key,
)
from backend.developer.scan_routes import (
    _apply_dynamic_cors,
    _build_auth_rejection,
    _extract_api_key,
)
from backend.file_scanner.analyzer import (
    FileScanReport,
    FileSecurityAnalyzer,
    get_scan_history_buffer,
)
from backend.file_scanner.extractors import MAX_FILE_SIZE_BYTES, UniversalFileExtractor

logger = logging.getLogger("promptguard.file_scanner.routes")
router = APIRouter(prefix="/api/scan/file", tags=["File Security Scanner"])

CHUNK_SIZE = 1024 * 1024  # 1 MB streaming chunks
TRAILER_WINDOW = 65536
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1"})

# Bounded LRU cache (max=100 reports) for extension download forensic console deep-links
_EXT_CACHE_MAX = 100
_EXTENSION_REPORT_CACHE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_EXT_CACHE_LOCK = threading.Lock()


class LocalDownloadScanRequest(BaseModel):
    local_path: str = Field(..., min_length=1, max_length=2048)
    source_url: str = Field(default="", max_length=4096)
    policy_mode: str = Field(default="strict")
    redact_pii: bool = Field(default=False)


def _normalize_policy_mode(raw_mode: str | None) -> str:
    mode = (raw_mode or "strict").strip().lower()
    return mode if mode in ("strict", "sanitize", "monitor") else "strict"


def _resolve_raw_client_host(request: Request) -> str:
    """Resolve physical client host without trusting spoofable X-Forwarded-For."""
    if request.client and request.client.host:
        host = str(request.client.host).strip()
        if host == "testclient":
            return "127.0.0.1"
        return host
    return "127.0.0.1"


def _finalize_outside_forensics(
    sha256: Any,
    md5: Any,
    sha1: Any,
    byte_counts: list[int],
    total_size: int,
    header_bytes: bytearray,
    trailer_buffer: bytearray,
) -> dict[str, Any]:
    entropy = 0.0
    for count in byte_counts:
        if count > 0:
            p = count / total_size
            entropy -= p * math.log2(p)
    return {
        "sha256": sha256.hexdigest(),
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "file_size_bytes": total_size,
        "shannon_entropy": round(entropy, 4),
        "header_bytes": bytes(header_bytes),
        "trailer_bytes": bytes(trailer_buffer),
    }


def _update_forensic_stats(
    chunk: bytes,
    sha256: Any,
    md5: Any,
    sha1: Any,
    byte_counts: list[int],
    header_bytes: bytearray,
    trailer_buffer: bytearray,
) -> None:
    sha256.update(chunk)
    md5.update(chunk)
    sha1.update(chunk)
    for b in chunk:
        byte_counts[b] += 1
    if len(header_bytes) < 8192:
        needed = 8192 - len(header_bytes)
        header_bytes.extend(chunk[:needed])
    trailer_buffer.extend(chunk)
    if len(trailer_buffer) > TRAILER_WINDOW:
        del trailer_buffer[:-TRAILER_WINDOW]


async def _stream_upload_to_tempfile(file: UploadFile) -> tuple[str, dict[str, Any]]:
    """Stream UploadFile to temporary disk file and compute cryptographic forensics."""
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = tmp.name
            sha256 = hashlib.sha256()
            md5 = hashlib.md5()
            sha1 = hashlib.sha1()
            byte_counts = [0] * 256
            total_size = 0
            header_bytes = bytearray()
            trailer_buffer = bytearray()

            while True:
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE_BYTES:
                    raise OverflowError(
                        f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB."
                    )
                _update_forensic_stats(chunk, sha256, md5, sha1, byte_counts, header_bytes, trailer_buffer)
                tmp.write(chunk)
            tmp.flush()

        if total_size == 0:
            raise ValueError("Uploaded file is empty (0 bytes).")

        forensics = _finalize_outside_forensics(
            sha256, md5, sha1, byte_counts, total_size, header_bytes, trailer_buffer
        )
        return tmp_path, forensics
    except Exception:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _compute_outside_forensics_from_disk(file_path: str) -> dict[str, Any]:
    """Read an existing disk file in chunks and compute cryptographic forensics."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    byte_counts = [0] * 256
    total_size = 0
    header_bytes = bytearray()
    trailer_buffer = bytearray()

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            total_size += len(chunk)
            if total_size > MAX_FILE_SIZE_BYTES:
                raise OverflowError(
                    f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB."
                )
            _update_forensic_stats(chunk, sha256, md5, sha1, byte_counts, header_bytes, trailer_buffer)

    if total_size == 0:
        raise ValueError("File is empty (0 bytes).")

    return _finalize_outside_forensics(
        sha256, md5, sha1, byte_counts, total_size, header_bytes, trailer_buffer
    )


def _execute_file_scan_pipeline(
    filename: str,
    file_path: str,
    outside_forensics: dict[str, Any],
    mode: str = "strict",
    redact_pii: bool = False,
    expected_category: str = "all",
    custom_rules: dict[str, Any] | None = None,
) -> FileScanReport:
    """Execute UniversalFileExtractor + FileSecurityAnalyzer with full platform parity."""
    doc = UniversalFileExtractor.extract(
        filename=filename,
        file_path=file_path,
        expected_category=expected_category,
        outside_forensics=outside_forensics,
        custom_rules=custom_rules,
    )
    return FileSecurityAnalyzer.analyze(
        doc=doc,
        mode=mode,
        redact_pii=redact_pii,
        custom_rules=custom_rules,
    )


def _cache_extension_report(scan_id: str, payload: dict[str, Any]) -> None:
    with _EXT_CACHE_LOCK:
        if scan_id in _EXTENSION_REPORT_CACHE:
            _EXTENSION_REPORT_CACHE.move_to_end(scan_id)
        _EXTENSION_REPORT_CACHE[scan_id] = payload
        while len(_EXTENSION_REPORT_CACHE) > _EXT_CACHE_MAX:
            _EXTENSION_REPORT_CACHE.popitem(last=False)


def _get_cached_extension_report(scan_id: str) -> dict[str, Any] | None:
    with _EXT_CACHE_LOCK:
        data = _EXTENSION_REPORT_CACHE.get(scan_id)
        if data is not None:
            _EXTENSION_REPORT_CACHE.move_to_end(scan_id)
        return data


def _build_extension_response_payload(
    report: FileScanReport,
    scan_id: str,
    source_url: str = "",
) -> dict[str, Any]:
    """Combine full FileScanReport JSON with extension download guard convenience fields."""
    payload = report.to_dict()
    risk_pct = round(report.overall_risk_score * 100, 1)
    primary_reason = report.safe_to_open_headline
    if report.findings:
        top_title = str(report.findings[0].get("title") or "").strip()
        if top_title:
            primary_reason = f"{report.safe_to_open_headline} ({top_title})"
    payload.update({
        "scan_id": scan_id,
        "verdict": report.decision,
        "risk_score": risk_pct,
        "blocked": report.decision == "BLOCK",
        "source_url": source_url or "",
        "verdict_summary": primary_reason,
        "threat_breakdown": dict(report.vector_scores),
        "top_findings": list(report.findings[:6]),
    })
    return payload


def _authorize_extension_request(
    request: Request,
    authorization: str | None,
    x_api_key: str | None,
    *,
    loopback_only: bool = False,
) -> tuple[dict[str, Any] | None, dict[str, str], JSONResponse | None]:
    """Authenticate extension endpoints via X-API-Key OR seamless localhost workstation mode."""
    client_host = _resolve_raw_client_host(request)
    is_loopback = client_host in _LOOPBACK_HOSTS
    if loopback_only and not is_loopback:
        return None, {}, JSONResponse(
            status_code=403,
            content={
                "error": "scan-local-download is strictly restricted to localhost loopback requests.",
                "code": "loopback_only",
            },
        )

    raw_key = _extract_api_key(request, authorization, x_api_key)
    resp_headers: dict[str, str] = {}

    if raw_key:
        origin = request.headers.get("origin")
        is_valid, key_row, rejection_code = verify_api_key(
            raw_key,
            client_ip=client_host,
            origin=origin,
            required_scope="defend:input",
        )
        if not is_valid:
            return None, {}, _build_auth_rejection(rejection_code, key_row)

        assert key_row is not None
        tier = key_row.get("tier", "free")
        allowed, limit, remaining, reset_epoch, retry_after = get_tiered_rate_limiter().check_rate_limit(
            key_row["id"], tier=tier
        )
        resp_headers = {
            "X-RateLimit-Limit": str(limit),
            "X-RateLimit-Remaining": str(remaining),
            "X-RateLimit-Reset": str(reset_epoch),
        }
        _apply_dynamic_cors(resp_headers, request, key_row)
        if not allowed:
            resp_headers["Retry-After"] = str(retry_after)
            return None, resp_headers, JSONResponse(
                status_code=429,
                content={
                    "error": f"Rate limit exceeded for tier '{tier}'.",
                    "code": "rate_limit_exceeded",
                    "retry_after": retry_after,
                },
                headers=resp_headers,
            )
        return key_row, resp_headers, None

    if is_loopback:
        _apply_dynamic_cors(resp_headers, request, None)
        return None, resp_headers, None

    return None, {}, JSONResponse(
        status_code=401,
        content={
            "error": "Authentication required. Provide X-API-Key / Bearer token or connect from localhost.",
            "code": "missing_api_key",
        },
        headers={"WWW-Authenticate": "Bearer realm='PromptGuard Extension API'"},
    )


def _validate_local_download_path(raw_path: str) -> tuple[str | None, JSONResponse | None]:
    """Validate that local_path resolves to a safe, existing regular user file <= 100 MB."""
    if not raw_path or "\x00" in raw_path:
        return None, JSONResponse(
            status_code=400,
            content={"error": "Invalid local file path.", "code": "invalid_path"},
        )

    resolved = os.path.realpath(os.path.abspath(raw_path.strip()))
    norm_lower = resolved.replace("/", "\\").lower() if os.name == "nt" else resolved.lower()

    blocked_prefixes = [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata\\microsoft",
        "/etc",
        "/proc",
        "/sys",
        "/dev",
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
    ]
    for prefix in blocked_prefixes:
        if norm_lower == prefix or norm_lower.startswith(prefix + ("\\" if os.name == "nt" else "/")):
            return None, JSONResponse(
                status_code=403,
                content={"error": "Access to protected system directory is denied.", "code": "restricted_path"},
            )

    basename_lower = os.path.basename(norm_lower)
    if basename_lower.startswith(".env") or basename_lower.startswith("telemetry.db") or basename_lower.startswith("platform.db") or basename_lower.startswith("client_secret"):
        return None, JSONResponse(
            status_code=403,
            content={"error": "Access to restricted platform configuration/database file is denied.", "code": "restricted_path"},
        )

    if not os.path.exists(resolved) or not os.path.isfile(resolved):
        return None, JSONResponse(
            status_code=404,
            content={"error": "Downloaded file does not exist or is not a regular file.", "code": "file_not_found"},
        )

    size_bytes = os.path.getsize(resolved)
    if size_bytes == 0:
        return None, JSONResponse(
            status_code=400,
            content={"error": "Downloaded file is empty (0 bytes).", "code": "empty_file"},
        )
    if size_bytes > MAX_FILE_SIZE_BYTES:
        return None, JSONResponse(
            status_code=413,
            content={
                "error": f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB.",
                "code": "file_too_large",
            },
        )
    return resolved, None


@router.post("")
async def scan_file_dashboard(
    file: UploadFile = File(...),
    mode: str = Form("strict"),
    redact_pii: bool = Form(False),
    expected_category: str = Form("all"),
    custom_rules: str = Form("{}"),
) -> JSONResponse:
    """Scan uploaded file for indirect prompt injections, macros, XSS, and structural threats."""
    tmp_path = None
    try:
        rules_obj = {}
        if custom_rules:
            try:
                rules_obj = json.loads(custom_rules) if isinstance(custom_rules, str) else custom_rules
            except Exception:
                rules_obj = {}

        try:
            tmp_path, outside_forensics = await _stream_upload_to_tempfile(file)
        except OverflowError as size_err:
            return JSONResponse(
                status_code=413,
                content={"error": str(size_err), "detail": str(size_err), "code": "file_too_large"},
            )
        except ValueError as empty_err:
            return JSONResponse(
                status_code=400,
                content={"error": str(empty_err), "code": "empty_file"},
            )

        filename = file.filename or "uploaded_document"
        report = _execute_file_scan_pipeline(
            filename=filename,
            file_path=tmp_path,
            outside_forensics=outside_forensics,
            mode=mode,
            redact_pii=redact_pii,
            expected_category=expected_category,
            custom_rules=rules_obj,
        )
        return JSONResponse(status_code=200, content=report.to_dict())

    except Exception as exc:
        logger.exception("Error processing file scan: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"error": f"Internal scan failure: {str(exc)[:150]}", "code": "scan_failed"},
        )
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError as cleanup_err:
                logger.warning("Failed to remove temporary file '%s': %s", tmp_path, cleanup_err)


async def extension_scan_uploaded_file(
    request: Request,
    file: UploadFile = File(...),
    policy_mode: str = Form("strict"),
    mode: str | None = Form(None),
    source_url: str = Form(""),
    redact_pii: bool = Form(False),
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> JSONResponse:
    """Scan multipart uploaded file bytes from Chrome Extension with full Web Scanner engine parity."""
    start_ts = time.perf_counter()
    key_row, resp_headers, auth_err = _authorize_extension_request(
        request, authorization, x_api_key, loopback_only=False
    )
    if auth_err is not None:
        return auth_err

    tmp_path = None
    try:
        try:
            tmp_path, outside_forensics = await _stream_upload_to_tempfile(file)
        except OverflowError as size_err:
            return JSONResponse(
                status_code=413,
                content={"error": str(size_err), "code": "file_too_large"},
                headers=resp_headers,
            )
        except ValueError as empty_err:
            return JSONResponse(
                status_code=400,
                content={"error": str(empty_err), "code": "empty_file"},
                headers=resp_headers,
            )

        resolved_mode = _normalize_policy_mode(mode or policy_mode)
        filename = os.path.basename(file.filename or "") or "downloaded_file"
        report = _execute_file_scan_pipeline(
            filename=filename,
            file_path=tmp_path,
            outside_forensics=outside_forensics,
            mode=resolved_mode,
            redact_pii=redact_pii,
        )
        scan_id = f"ext_{secrets.token_hex(10)}"
        payload = _build_extension_response_payload(report, scan_id=scan_id, source_url=source_url)
        _cache_extension_report(scan_id, payload)

        if key_row is not None:
            threat_cat = report.findings[0]["category"] if report.findings else None
            record_api_key_usage(
                api_key_id=key_row["id"],
                endpoint="/api/extension/scan-file",
                status_code=200 if report.decision != "BLOCK" else 403,
                action_taken=report.decision,
                risk_score=report.overall_risk_score,
                threat_category=threat_cat,
                latency_ms=round((time.perf_counter() - start_ts) * 1000, 2),
            )

        return JSONResponse(status_code=200, content=payload, headers=resp_headers)
    except Exception as exc:
        logger.exception("Extension multipart scan failure: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"error": f"Extension file scan failure: {str(exc)[:150]}", "code": "scan_failed"},
            headers=resp_headers,
        )
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


async def extension_scan_local_download(
    request: Request,
    body: LocalDownloadScanRequest,
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> JSONResponse:
    """Scan an exact downloaded file directly from local disk (strictly loopback-only)."""
    start_ts = time.perf_counter()
    key_row, resp_headers, auth_err = _authorize_extension_request(
        request, authorization, x_api_key, loopback_only=True
    )
    if auth_err is not None:
        return auth_err

    resolved_path, path_err = _validate_local_download_path(body.local_path)
    if path_err is not None:
        return path_err
    assert resolved_path is not None

    try:
        try:
            outside_forensics = _compute_outside_forensics_from_disk(resolved_path)
        except OverflowError as size_err:
            return JSONResponse(
                status_code=413,
                content={"error": str(size_err), "code": "file_too_large"},
                headers=resp_headers,
            )
        except ValueError as empty_err:
            return JSONResponse(
                status_code=400,
                content={"error": str(empty_err), "code": "empty_file"},
                headers=resp_headers,
            )

        resolved_mode = _normalize_policy_mode(body.policy_mode)
        filename = os.path.basename(resolved_path) or "downloaded_file"
        report = _execute_file_scan_pipeline(
            filename=filename,
            file_path=resolved_path,
            outside_forensics=outside_forensics,
            mode=resolved_mode,
            redact_pii=body.redact_pii,
        )
        scan_id = f"ext_{secrets.token_hex(10)}"
        payload = _build_extension_response_payload(report, scan_id=scan_id, source_url=body.source_url)
        _cache_extension_report(scan_id, payload)

        if key_row is not None:
            threat_cat = report.findings[0]["category"] if report.findings else None
            record_api_key_usage(
                api_key_id=key_row["id"],
                endpoint="/api/extension/scan-local-download",
                status_code=200 if report.decision != "BLOCK" else 403,
                action_taken=report.decision,
                risk_score=report.overall_risk_score,
                threat_category=threat_cat,
                latency_ms=round((time.perf_counter() - start_ts) * 1000, 2),
            )

        return JSONResponse(status_code=200, content=payload, headers=resp_headers)
    except Exception as exc:
        logger.exception("Extension local download scan failure: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"error": f"Extension local scan failure: {str(exc)[:150]}", "code": "scan_failed"},
            headers=resp_headers,
        )


async def get_extension_scan_report(
    scan_id: str,
    request: Request,
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> JSONResponse:
    """Retrieve a cached extension scan dossier by scan_id for Full Forensic Console rendering."""
    _, resp_headers, auth_err = _authorize_extension_request(
        request, authorization, x_api_key, loopback_only=False
    )
    if auth_err is not None:
        return auth_err

    if not re.fullmatch(r"ext_[a-f0-9]{8,40}", scan_id):
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid scan_id format.", "code": "invalid_scan_id"},
            headers=resp_headers,
        )

    cached = _get_cached_extension_report(scan_id)
    if cached is None:
        return JSONResponse(
            status_code=404,
            content={"error": "Scan report not found or expired from cache.", "code": "report_not_found"},
            headers=resp_headers,
        )

    return JSONResponse(status_code=200, content=cached, headers=resp_headers)


@router.get("/stats")
async def get_file_scanner_stats() -> JSONResponse:
    """Return live session file safety analytics and recent scan history."""
    stats = get_scan_history_buffer().get_stats()
    return JSONResponse(status_code=200, content=stats)


@router.get("/supported")
async def get_supported_formats() -> JSONResponse:
    """Return the matrix of supported file extensions, limits, and threat coverage."""
    data = {
        "max_file_size_mb": 100,
        "max_pages": 500,
        "supported_categories": {
            "documents": [".pdf", ".docx", ".doc", ".rtf"],
            "spreadsheets": [".xlsx", ".xls", ".csv", ".tsv"],
            "presentations": [".pptx", ".ppt"],
            "code_and_markup": [
                ".html", ".htm", ".svg", ".xml", ".js", ".jsx", ".ts",
                ".css", ".json", ".yaml", ".yml", ".txt", ".md", ".py",
                ".sql", ".log", ".ini", ".env", ".sh", ".bash",
            ],
            "archives": [".zip"],
        },
        "threat_coverage": [
            "Indirect Prompt Injection (IPI) across pages and chunks",
            "Active Scripting (PDF /JavaScript, /Launch, /OpenAction)",
            "VBA Macro Containers (Office word/vbaProject.bin, xl/vbaProject.bin)",
            "Critical Extension Spoofing (Executable PE/ELF/Mach-O disguised as docs)",
            "Zip-Bomb (entry count & decompression limits) and Zip-Slip Path Traversal",
            "Formula / DDE Command Injection (=CMD|, PowerShell, WEBSERVICE)",
            "XSS and Dynamic Script Injection (<script>, event handlers, foreignObject)",
            "Obfuscation (Zero-Width Unicode tags, Base64 prompt injections, CSS hidden text)",
            "Secrets & PII (AWS keys, OpenAI keys, PromptGuard keys, Luhn credit cards, SSN, emails)",
            "Phishing Links & Malicious URLs (Punycode, IP hosts, brand impersonation)",
            "Appended File Overlays & Polyglot Payload Containers",
        ],
        "governance_status": "UNAPPROVED_RESEARCH_BASELINE",
    }
    return JSONResponse(status_code=200, content=data)
