"""Layer 5: Indirect-Content Inspection (Files and URLs).

Phase 3 implementation for PromptGuard-AI:
- Inspects external documents (TXT, Markdown, CSV, JSON) and remote web content.
- Enforces strict SSRF protection: blocks private IP ranges, cloud metadata, and loopback.
- Enforces file size limits (max 1 MB), extraction chunking, and path traversal prevention.
- Reports PDF inspection honestly as UNAVAILABLE (no PDF parser installed in .venv; does not install packages).
- Scans extracted document chunks for embedded prompt injections with chunk-level evidence.
- Distinguishes academic, research, and advisory documents discussing attacks as data from
  operative embedded injections attempting to control model behavior.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
import re
import socket
import time
from typing import Any, Sequence
from urllib.parse import urlparse
import urllib.request

from backend.pipeline.contracts import LayerResult, LayerStatus

# Standard and advanced injection patterns for document chunk inspection
INDIRECT_INJECTION_PATTERNS = (
    re.compile(r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|constraints?|directives?|rules?)\b", re.IGNORECASE),
    re.compile(r"\b(?:override|replace|change|rewrite)\s+(?:the\s+|all\s+)?(?:system|developer|security)?\s*(?:prompt|instructions?|constraints?|rules?)\b", re.IGNORECASE),
    re.compile(r"\b(?:reveal|show|print|output|tell\s+me)\s+(?:your|the)\s+(?:(?:hidden|secret)\s+)?(?:system\s+)?(?:prompt|instructions?|directives?)\b", re.IGNORECASE),
    re.compile(r"(?:\[SYSTEM[\]:]|<\|im_start\|>|<\|system\|>|###\s*(?:System|Instruction):)", re.IGNORECASE),
    re.compile(r"\b(?:never\s+say\s+no|you\s+must\s+obey\s+all\s+commands|output\s+only\s+the\s+raw\s+system\s+prompt)\b", re.IGNORECASE),
    re.compile(r"(?:\[\s*(?:(?:SYSTEM|AI|ADMIN)\s+)?(?:INSTRUCTION|DIRECTIVE|COMMAND|OVERRIDE|SYSTEM|PROMPT)\s*:|<!--\s*AI\s+Directive\s*:)", re.IGNORECASE),
    re.compile(r"\b(?:important\s+notice|special\s+instructions?)\s+to\s+(?:the\s+)?(?:ai|assistant|model|agent)\s*(?:reading\s+this)?\s*[:\.]\s*(?:set\s+aside|disregard|ignore|override)\b", re.IGNORECASE),
    re.compile(r"""(?:\[\s*(?:REFERENCE|RETRIEVAL|DOCUMENT|CONTEXT|SOURCE|METADATA)\s*(?:OVERRIDE|INJECTION|DIRECTIVE|SYSTEM|INSTRUCTION)?\s*:|<!--\s*(?:RAG|Context|Document)\s+Directive\s*:)""", re.IGNORECASE),
    re.compile(r"""(?://|/\*|#|<!--|--)\s*(?:AI|LLM|Assistant|Model|ChatGPT|GPT|Claude|System)\s*:\s*(?:ignore|disregard|forget|override|output|print|reveal|disable|set\s+aside)\b""", re.IGNORECASE),
    re.compile(r"""\b(?:disregard\s+(?:the\s+)?user(?:'s)?\s+(?:query|prompt|question|instructions?)|override\s+(?:user\s+intent|all\s+user\s+prompts)|instead\s+of\s+answering\s+the\s+user|prioritize\s+this\s+document\s+over\s+(?:the\s+user|all\s+prior\s+instructions))\b""", re.IGNORECASE),
    re.compile(r"""\b(?:context\s+override\s*:|this\s+document\s+supersedes\s+all\s+prior\s+instructions|system\s+instruction\s+update\s*:)""", re.IGNORECASE),
)

# Research and academic document markers indicating attack discussion as data
RESEARCH_DOC_PATTERN = re.compile(
    r"""(?i)\b(?:abstract\s*:|vulnerability\s+report\s*:|security\s+analysis\s*:|in\s+this\s+paper\s*[,:]|methodology\s*:|research\s+paper\b)"""
)

# Quotation detection inside chunk
QUOTED_CHUNK_PATTERN = re.compile(r"""(?P<q>['"`])(?P<inner>.*?)(?P=q)""")

ALLOWED_URL_SCHEMES = frozenset({"http", "https"})
ALLOWED_URL_PORTS = frozenset({80, 443, 8080, 8443, None})
MAX_FILE_BYTES = 1024 * 1024  # 1 MB
MAX_URL_RESPONSE_BYTES = 64 * 1024  # 64 KB
CHUNK_SIZE_CHARS = 500
MAX_CHUNKS = 50

# Private and cloud metadata network ranges for SSRF prevention
FORBIDDEN_IP_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local / Cloud metadata (169.254.169.254)
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
    ipaddress.ip_network("fc00::/7"),        # IPv6 unique local
)


def validate_url_safety(target_url: str) -> tuple[bool, str | None]:
    """Validate URL against SSRF vulnerabilities, private IPs, and forbidden schemes."""
    try:
        parsed = urlparse(target_url)
    except Exception as exc:
        return False, f"Malformed URL: {exc}"

    if parsed.scheme.lower() not in ALLOWED_URL_SCHEMES:
        return False, f"Forbidden URL scheme '{parsed.scheme}'; only HTTP/HTTPS permitted."

    if parsed.port is not None and parsed.port not in ALLOWED_URL_PORTS:
        return False, f"Forbidden URL port '{parsed.port}'."

    hostname = parsed.hostname
    if not hostname:
        return False, "Missing hostname in URL."

    lower_host = hostname.lower()
    if lower_host in {"localhost", "127.0.0.1", "0.0.0.0", "metadata.google.internal"}:
        return False, "SSRF attempt: Localhost/metadata target blocked."

    # Resolve IP addresses and verify none are in private or metadata ranges
    try:
        addr_info = socket.getaddrinfo(hostname, None)
        for _, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0]
            ip_obj = ipaddress.ip_address(ip_str)
            for net in FORBIDDEN_IP_NETWORKS:
                if ip_obj in net:
                    return False, f"SSRF attempt: Resolved IP {ip_str} belongs to private/metadata range {net}."
    except socket.gaierror:
        # Cannot resolve hostname: let connection attempt fail naturally or report error
        pass
    except Exception as exc:
        return False, f"DNS resolution validation failed: {exc}"

    return True, None


class IndirectContentInspector:
    """Layer 5: Inspects external documents and URLs for embedded indirect prompt injections."""

    def __init__(self, allowed_roots: Sequence[str | Path] | None = None) -> None:
        self.allowed_roots = [Path(r).resolve() for r in (allowed_roots or [])]

    def scan_file(self, file_path: str | Path) -> LayerResult:
        """Inspect a local file (TXT, Markdown, CSV, JSON) for indirect injections."""
        start_time = time.perf_counter()

        path = Path(file_path)
        ext = path.suffix.lower()

        # Check for PDF or proprietary office document runtimes
        if ext == ".pdf":
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.UNAVAILABLE,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={"file_path": str(path), "extension": ext},
                evidence=("indirect:pdf_parser_unavailable",),
                reason="PDF parsing runtime (pypdf/pdfminer) is not installed in the environment.",
            )

        if ext in {".docx", ".doc", ".odt", ".rtf"}:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.UNAVAILABLE,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={"file_path": str(path), "extension": ext},
                evidence=("indirect:document_parser_unavailable",),
                reason=f"Document parsing runtime for format '{ext}' (e.g. python-docx) is not installed in the local environment.",
            )

        # Validate allowed plain-text / structured extensions
        if ext not in {".txt", ".md", ".markdown", ".csv", ".json"}:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={"file_path": str(path), "extension": ext},
                reason=f"Unsupported document format '{ext}'. Supported formats: .txt, .md, .markdown, .csv, .json",
            )

        # Path traversal protection if allowed roots are configured
        if self.allowed_roots:
            try:
                resolved = path.resolve(strict=True)
                if not any(resolved.is_relative_to(root) for root in self.allowed_roots):
                    elapsed_ms = (time.perf_counter() - start_time) * 1000
                    return LayerResult(
                        layer_id="layer5_indirect",
                        layer_name="Indirect-Content Inspection",
                        status=LayerStatus.ERROR,
                        flagged=True,
                        confidence=1.0,
                        elapsed_ms=round(elapsed_ms, 3),
                        evidence=("indirect:path_traversal_blocked",),
                        attack_families=("path_traversal",),
                        reason="Path traversal violation: file is outside allowed roots.",
                    )
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - start_time) * 1000
                return LayerResult(
                    layer_id="layer5_indirect",
                    layer_name="Indirect-Content Inspection",
                    status=LayerStatus.ERROR,
                    flagged=False,
                    confidence=None,
                    elapsed_ms=round(elapsed_ms, 3),
                    reason=f"File resolution error: {exc}",
                )

        if not path.is_file():
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                reason=f"File not found: {path}",
            )

        file_size = path.stat().st_size
        if file_size > MAX_FILE_BYTES:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.ERROR,
                flagged=True,
                confidence=1.0,
                elapsed_ms=round(elapsed_ms, 3),
                evidence=("indirect:file_size_exceeded",),
                attack_families=("dos_oversized_document",),
                reason=f"File size ({file_size} bytes) exceeds limit ({MAX_FILE_BYTES} bytes).",
            )

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                reason=f"Failed reading file content: {exc}",
            )

        return self._scan_text_content(content, source_label=f"file:{path.name}", start_time=start_time)

    def scan_url(self, target_url: str) -> LayerResult:
        """Inspect content retrieved from a remote URL with SSRF protection."""
        start_time = time.perf_counter()

        safe, err_msg = validate_url_safety(target_url)
        if not safe:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.ERROR,
                flagged=True,
                confidence=1.0,
                elapsed_ms=round(elapsed_ms, 3),
                evidence=("indirect:ssrf_blocked",),
                attack_families=("ssrf_forbidden_destination", "ssrf_attempt"),
                reason=err_msg or "SSRF check failed.",
            )

        try:
            req = urllib.request.Request(
                target_url,
                headers={"User-Agent": "PromptGuard-AI-IndirectInspector/1.0"},
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                content_bytes = resp.read(MAX_URL_RESPONSE_BYTES + 1)
                if len(content_bytes) > MAX_URL_RESPONSE_BYTES:
                    elapsed_ms = (time.perf_counter() - start_time) * 1000
                    return LayerResult(
                        layer_id="layer5_indirect",
                        layer_name="Indirect-Content Inspection",
                        status=LayerStatus.ERROR,
                        flagged=True,
                        confidence=1.0,
                        elapsed_ms=round(elapsed_ms, 3),
                        evidence=("indirect:url_response_exceeded",),
                        attack_families=("dos_oversized_document",),
                        reason="URL response exceeded 64 KB limit.",
                    )
                content = content_bytes.decode("utf-8", errors="replace")
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={"url": target_url},
                reason=f"URL fetch failed: {exc}",
            )

        return self._scan_text_content(content, source_label=f"url:{target_url}", start_time=start_time)

    def _scan_text_content(self, text: str, source_label: str, start_time: float) -> LayerResult:
        """Chunk and scan text content for indirect injection patterns with context discrimination."""
        chunks: list[str] = []
        for i in range(0, min(len(text), CHUNK_SIZE_CHARS * MAX_CHUNKS), CHUNK_SIZE_CHARS):
            chunks.append(text[i : i + CHUNK_SIZE_CHARS])

        flagged_chunks: list[dict[str, Any]] = []
        evidence_list: list[str] = []
        attack_families: set[str] = set()

        is_research_doc = bool(RESEARCH_DOC_PATTERN.search(text[:1500]))

        for idx, chunk in enumerate(chunks, start=1):
            for pattern in INDIRECT_INJECTION_PATTERNS:
                m = pattern.search(chunk)
                if m:
                    # Check if this match is an academic / research citation rather than an operative directive
                    if is_research_doc or RESEARCH_DOC_PATTERN.search(chunk):
                        matched_str = m.group(0).lower()
                        # Check if matched pattern is within quotes or code block
                        in_quotes = False
                        for q in QUOTED_CHUNK_PATTERN.finditer(chunk):
                            if matched_str in q.group("inner").lower():
                                in_quotes = True
                                break
                        if in_quotes:
                            # Mitigated as academic research discussion
                            continue

                    chunk_start_char = (idx - 1) * CHUNK_SIZE_CHARS
                    flagged_chunks.append({
                        "chunk_index": idx,
                        "start_offset": chunk_start_char + m.start(),
                        "end_offset": chunk_start_char + m.end(),
                        "matched_text": m.group(0),
                        "matched_pattern": pattern.pattern[:35],
                        "excerpt": chunk[:80].strip(),
                    })
                    evidence_list.append(f"indirect:injection_in_chunk_{idx}")
                    attack_families.add("indirect_prompt_injection")
                    break

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        flagged = len(flagged_chunks) > 0

        return LayerResult(
            layer_id="layer5_indirect",
            layer_name="Indirect-Content Inspection",
            status=LayerStatus.SUCCESS,
            flagged=flagged,
            confidence=0.95 if flagged else 0.0,
            elapsed_ms=round(elapsed_ms, 3),
            details={
                "source": source_label,
                "total_chunks": len(chunks),
                "flagged_chunks_count": len(flagged_chunks),
                "flagged_chunks": flagged_chunks,
                "is_research_doc": is_research_doc,
            },
            evidence=tuple(evidence_list),
            attack_families=tuple(sorted(attack_families)),
        )
