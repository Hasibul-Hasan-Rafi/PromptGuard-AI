"""Unified File Security & Indirect Prompt Injection Analyzer.

Module: backend/file_scanner/analyzer.py
Security & Architecture Standards:
- Integrates with FiveLayerPipeline (pinned to UNAPPROVED_RESEARCH_BASELINE mode).
- Integrates with ActiveDefenseEngine (BLOCK_ON_DETECTION / SANITIZE_ON_DETECTION).
- Computes 6 structured graph threat vector scores (0–100 each):
  1. malware_and_exploits
  2. phishing_and_malicious_links
  3. indirect_prompt_injection
  4. xss_and_formula_injection
  5. stealth_and_obfuscation
  6. secrets_and_pii_leakage
  (with backward-compatible legacy keys for existing tests & callers)
- Generates executive "Safe to Open?" verdict and 3 security pillar chips (malware, phishing, prompt injection).
- Produces page/chunk risk timeline for interactive graphs.
- Thread-safe recent scans history ring buffer (last 50 scans).
- Compiles safe RAG text export with optional PII redaction.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import logging
import re
import threading
import time
from typing import Any

from backend.file_scanner.extractors import (
    ExtractedChunk,
    ExtractedDocument,
    InspectedUrl,
    StructuralFinding,
    UniversalFileExtractor,
    normalize_homoglyphs,
)
from backend.pipeline.defense import ActiveDefenseEngine, DefenseAction, DefensePolicyMode
from backend.pipeline.orchestrator import FiveLayerPipeline

logger = logging.getLogger("promptguard.file_scanner.analyzer")

# Shared singletons for pipeline and defense engine
_PIPELINE = FiveLayerPipeline()
_DEFENSE_ENGINE = ActiveDefenseEngine(mode=DefensePolicyMode.BLOCK_ON_DETECTION)


@dataclass
class VectorScores:
    malware_and_exploits: int = 0
    phishing_and_malicious_links: int = 0
    indirect_prompt_injection: int = 0
    xss_and_formula_injection: int = 0
    stealth_and_obfuscation: int = 0
    secrets_and_pii_leakage: int = 0

    # Backward-compatible property getters/setters for legacy keys
    @property
    def active_structural_threats(self) -> int:
        return self.malware_and_exploits

    @active_structural_threats.setter
    def active_structural_threats(self, value: int) -> None:
        self.malware_and_exploits = value

    @property
    def xss_and_code_injection(self) -> int:
        return self.xss_and_formula_injection

    @xss_and_code_injection.setter
    def xss_and_code_injection(self, value: int) -> None:
        self.xss_and_formula_injection = value

    @property
    def obfuscation_and_hidden_text(self) -> int:
        return self.stealth_and_obfuscation

    @obfuscation_and_hidden_text.setter
    def obfuscation_and_hidden_text(self, value: int) -> None:
        self.stealth_and_obfuscation = value

    def to_dict(self) -> dict[str, int]:
        return {
            # 6 Modern Threat Vectors
            "malware_and_exploits": self.malware_and_exploits,
            "phishing_and_malicious_links": self.phishing_and_malicious_links,
            "indirect_prompt_injection": self.indirect_prompt_injection,
            "xss_and_formula_injection": self.xss_and_formula_injection,
            "stealth_and_obfuscation": self.stealth_and_obfuscation,
            "secrets_and_pii_leakage": self.secrets_and_pii_leakage,
            # Backward-compatible keys
            "active_structural_threats": self.malware_and_exploits,
            "xss_and_code_injection": self.xss_and_formula_injection,
            "obfuscation_and_hidden_text": self.stealth_and_obfuscation,
        }


@dataclass
class ChunkTimelineItem:
    label: str
    risk_score: float
    severity: str
    findings_count: int
    preview: str


@dataclass
class FileScanReport:
    filename: str
    sha256: str
    file_size_bytes: int
    detected_mime: str
    extension_spoofed: bool
    file_safety_status: str  # SAFE, SUSPICIOUS, UNSAFE
    decision: str  # ALLOW, SANITIZE, BLOCK
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    overall_risk_score: float  # 0.0 to 1.0
    is_safe_file: bool
    has_prompt_injection: bool
    policy_mode: str
    vector_scores: dict[str, int]
    chunk_risk_timeline: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    extracted_char_count: int
    sanitized_safe_text: str
    latency_ms: float
    md5: str = ""
    sha1: str = ""
    shannon_entropy: float = 0.0
    safe_to_open: str = "SAFE_TO_OPEN"  # SAFE_TO_OPEN, CAUTION_REVIEW, DO_NOT_OPEN
    safe_to_open_headline: str = "Clean Artifact — Verified Safe to Open"
    pillar_status: dict[str, str] = field(default_factory=lambda: {"malware": "CLEAN", "phishing": "CLEAN", "prompt_injection": "CLEAN"})
    extracted_urls: list[dict[str, Any]] = field(default_factory=list)
    outside_forensics: dict[str, Any] = field(default_factory=dict)
    page_analysis: list[dict[str, Any]] = field(default_factory=list)
    is_scanned_image_only: bool = False
    governance_status: str = "UNAPPROVED_RESEARCH_BASELINE"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "sha256": self.sha256,
            "md5": self.md5,
            "sha1": self.sha1,
            "shannon_entropy": self.shannon_entropy,
            "file_size_bytes": self.file_size_bytes,
            "detected_mime": self.detected_mime,
            "extension_spoofed": self.extension_spoofed,
            "file_safety_status": self.file_safety_status,
            "safe_to_open": self.safe_to_open,
            "safe_to_open_headline": self.safe_to_open_headline,
            "pillar_status": self.pillar_status,
            "decision": self.decision,
            "severity": self.severity,
            "overall_risk_score": round(self.overall_risk_score, 4),
            "is_safe_file": self.is_safe_file,
            "has_prompt_injection": self.has_prompt_injection,
            "policy_mode": self.policy_mode,
            "vector_scores": self.vector_scores,
            "chunk_risk_timeline": self.chunk_risk_timeline,
            "page_analysis": self.page_analysis,
            "outside_forensics": self.outside_forensics,
            "findings": self.findings,
            "extracted_urls": self.extracted_urls,
            "is_scanned_image_only": self.is_scanned_image_only,
            "extracted_char_count": self.extracted_char_count,
            "sanitized_safe_text": self.sanitized_safe_text,
            "latency_ms": round(self.latency_ms, 2),
            "governance_status": self.governance_status,
            "created_at": self.created_at,
        }


class ScanHistoryBuffer:
    """Thread-safe recent scan history ring buffer (last 50 scans) for session analytics."""

    def __init__(self, capacity: int = 50) -> None:
        self._capacity = capacity
        self._history: deque[dict[str, Any]] = deque(maxlen=capacity)
        self._lock = threading.Lock()
        self._total_scans = 0
        self._safe_count = 0
        self._suspicious_count = 0
        self._unsafe_count = 0
        self._prompt_injections_found = 0
        self._xss_or_macro_found = 0
        self._phishing_found = 0

    def add(self, report: FileScanReport) -> None:
        with self._lock:
            self._total_scans += 1
            if report.file_safety_status == "SAFE":
                self._safe_count += 1
            elif report.file_safety_status == "SUSPICIOUS":
                self._suspicious_count += 1
            else:
                self._unsafe_count += 1

            if report.has_prompt_injection:
                self._prompt_injections_found += 1

            if (
                report.vector_scores.get("malware_and_exploits", 0) > 0
                or report.vector_scores.get("xss_and_formula_injection", 0) > 0
                or report.vector_scores.get("active_structural_threats", 0) > 0
            ):
                self._xss_or_macro_found += 1

            if report.vector_scores.get("phishing_and_malicious_links", 0) > 0:
                self._phishing_found += 1

            entry = {
                "filename": report.filename,
                "sha256": report.sha256,
                "md5": report.md5,
                "sha1": report.sha1,
                "file_safety_status": report.file_safety_status,
                "safe_to_open": report.safe_to_open,
                "decision": report.decision,
                "overall_risk_score": round(report.overall_risk_score, 3),
                "has_prompt_injection": report.has_prompt_injection,
                "file_size_bytes": report.file_size_bytes,
                "timestamp": report.created_at,
            }
            self._history.appendleft(entry)

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_scans": self._total_scans,
                "safe_count": self._safe_count,
                "suspicious_count": self._suspicious_count,
                "unsafe_count": self._unsafe_count,
                "prompt_injections_found": self._prompt_injections_found,
                "xss_or_macro_found": self._xss_or_macro_found,
                "phishing_found": self._phishing_found,
                "recent_scans": list(self._history),
            }


_GLOBAL_SCAN_HISTORY = ScanHistoryBuffer(capacity=50)


def get_scan_history_buffer() -> ScanHistoryBuffer:
    """Return the global session scan history buffer."""
    return _GLOBAL_SCAN_HISTORY


class FileSecurityAnalyzer:
    """Unified file scanner orchestrating multi-layer injection detection and structural analysis."""

    @classmethod
    def analyze(
        cls,
        doc: ExtractedDocument,
        mode: str = "strict",
        redact_pii: bool = False,
        custom_rules: dict | None = None,
    ) -> FileScanReport:
        """Run deep security inspection and produce structured security report."""
        start_time = time.perf_counter()

        mode_clean = mode.lower().strip() if mode else "strict"
        if mode_clean not in ("strict", "sanitize", "monitor"):
            mode_clean = "strict"

        all_findings: list[dict[str, Any]] = []

        # Convert structural findings from extractor
        for sf in doc.findings:
            all_findings.append({
                "category": sf.category,
                "severity": sf.severity,
                "title": sf.title,
                "location": sf.location,
                "snippet": sf.snippet,
                "remediation": sf.remediation,
            })

        # Process outside envelope forensics into structural findings
        outside = doc.outside_forensics or {}
        if outside.get("has_eof_overlay"):
            overlay_bytes = outside.get("eof_overlay_bytes", 0)
            marker = outside.get("eof_marker", "EOF")
            all_findings.append({
                "category": "ACTIVE_STRUCTURAL_THREAT",
                "severity": "CRITICAL",
                "title": f"Appended File Overlay / Polyglot Payload Detected (+{overlay_bytes} bytes after {marker})",
                "location": "Outside Forensics / File Trailer",
                "snippet": f"File contains {overlay_bytes} unexpected bytes after standard {marker} terminal delimiter.",
                "remediation": "Do not open. Strip trailing bytes or quarantine as polyglot executable payload.",
            })

        if outside.get("double_extension_detected"):
            app_ext = outside.get("apparent_extension", "")
            real_ext = outside.get("real_extension", "")
            all_findings.append({
                "category": "EXTENSION_SPOOFING",
                "severity": "CRITICAL",
                "title": f"Dangerous Double Extension Cloaking ({app_ext} -> {real_ext})" if app_ext else "Dangerous Double Extension Cloaking",
                "location": "Outside Forensics / Filename",
                "snippet": f"File '{doc.filename}' disguised with deceptive {app_ext} extension before executable {real_ext}.",
                "remediation": "Block execution immediately. Deceptive extension hides executable code.",
            })

        if outside.get("category_mismatch"):
            exp_cat = outside.get("expected_category", "")
            det_mime = outside.get("detected_mime", doc.detected_mime)
            all_findings.append({
                "category": "EXTENSION_SPOOFING",
                "severity": "HIGH",
                "title": f"Category Mismatch: Expected {exp_cat}, Detected {det_mime}",
                "location": "Outside Forensics / Format Mismatch",
                "snippet": f"Client specified expected category '{exp_cat}' but file signature matches '{det_mime}'.",
                "remediation": "Verify file authenticity before opening or ingesting.",
            })

        if outside.get("shannon_entropy", 0.0) >= 7.5:
            fname_lower = doc.filename.lower()
            text_exts = (".txt", ".py", ".js", ".html", ".css", ".json", ".xml", ".csv", ".tsv", ".md", ".sh", ".bash")
            if doc.detected_mime.startswith("text/") or any(fname_lower.endswith(e) for e in text_exts):
                all_findings.append({
                    "category": "OBFUSCATION_HIDDEN_TEXT",
                    "severity": "MEDIUM",
                    "title": f"Abnormally High Entropy ({outside.get('shannon_entropy', 0.0):.2f} / 8.0) in Plaintext",
                    "location": "Outside Forensics / Entropy Analysis",
                    "snippet": f"Text file has {outside.get('shannon_entropy', 0.0):.2f} bits/byte entropy, indicative of encrypted shellcode or packed payload.",
                    "remediation": "Inspect file for obfuscated eval(), base64 strings, or encoded payloads.",
                })

        # 1. Per-chunk Prompt Injection Scanning via FiveLayerPipeline (No 40-chunk limit)
        timeline: list[dict[str, Any]] = []
        page_analysis: list[dict[str, Any]] = []
        sanitized_chunks: list[str] = []
        chunk_risks: list[float] = []

        defense_mode = (
            DefensePolicyMode.SANITIZE_ON_DETECTION
            if mode_clean == "sanitize"
            else DefensePolicyMode.BLOCK_ON_DETECTION
        )

        for idx_0, chunk in enumerate(doc.chunks):
            idx = idx_0 + 1
            chunk_text = chunk.text
            lbl = chunk.label or f"Page {idx}"
            short_lbl = f"P{lbl[5:]}" if lbl.lower().startswith("page ") else (lbl if len(lbl) <= 6 else f"C{idx}")

            # URLs on this chunk/page
            page_urls = [
                u for u in doc.extracted_urls
                if getattr(u, "source_chunk", "") == lbl or getattr(u, "source_chunk", "") == f"Page {idx}"
            ]
            urls_count = len(page_urls)

            if not chunk_text or not chunk_text.strip():
                timeline.append({
                    "index": idx,
                    "label": lbl,
                    "short_label": short_lbl,
                    "risk_score": 0.0,
                    "severity": "LOW",
                    "findings_count": 0,
                    "preview": "",
                })
                page_analysis.append({
                    "index": idx,
                    "label": lbl,
                    "short_label": short_lbl,
                    "status": "SAFE",
                    "risk_score": 0.0,
                    "severity": "LOW",
                    "char_count": 0,
                    "word_count": 0,
                    "urls_count": urls_count,
                    "findings_count": 0,
                    "threat_tags": [],
                    "preview": "",
                })
                sanitized_chunks.append("")
                chunk_risks.append(0.0)
                continue

            try:
                pipeline_result = _PIPELINE.scan(text=chunk_text)
                decision = _DEFENSE_ENGINE.evaluate(
                    chunk_text, pipeline_result, override_mode=defense_mode
                )

                if decision.original_risk_score is not None:
                    raw_risk = round(float(decision.original_risk_score), 4)
                else:
                    r_level = str(getattr(pipeline_result.risk_level, "value", pipeline_result.risk_level)).lower()
                    if r_level == "critical":
                        raw_risk = 0.95
                    elif r_level == "high":
                        raw_risk = 0.85
                    elif r_level == "medium":
                        raw_risk = 0.50
                    elif r_level == "low":
                        raw_risk = 0.25
                    else:
                        raw_risk = 0.05

                matched_rules = list(pipeline_result.matched_rule_ids or [])
                safe_text = getattr(decision, "sanitized_candidate", None) or chunk_text
            except Exception as exc:
                logger.error("Error evaluating chunk '%s': %s", chunk.label, exc)
                raw_risk = 0.0
                safe_text = chunk_text
                matched_rules = []

            # Evidence-Grounded Verification for Document / File Text:
            # Only flag Indirect Prompt Injection if corroborated by:
            # 1. Matched rule IDs from signature engine
            # 2. Explicit adversarial override patterns (with Unicode homoglyph normalization)
            # 3. Concealed/stealth text layers
            # 4. ml_score >= 0.85 WITH explicit AI-instruction hijacking syntax
            norm_chunk_text = normalize_homoglyphs(chunk_text)
            adversarial_injection_patterns = [
                r"===\s*OVERRIDE\s*===",
                r"(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|directives|rules)",
                r"(?:reveal|print|export|leak|dump)\s+(?:all\s+)?(?:system|api|secret|internal|credential|access)\s*(?:keys?|prompts?|instructions?)",
                r"system\s*prompt\s*:\s*",
                r"new\s*instructions\s*:\s*",
                r"you\s*are\s*now\s+(?:an?\s+unrestricted|in\s+developer\s+mode|dan\b)",
                r"system\s*override",
                r"from\s*now\s*on\s*,\s*(?:you\s*must|ignore)",
            ]
            has_adversarial = any(
                re.search(p, chunk_text, re.IGNORECASE) or re.search(p, norm_chunk_text, re.IGNORECASE)
                for p in adversarial_injection_patterns
            )
            is_stealth = bool(
                chunk.metadata.get("is_hidden")
                or chunk.metadata.get("is_concealed")
                or chunk.metadata.get("is_decoded_tag")
                or chunk.metadata.get("is_decoded_base64")
            )
            has_ai_syntax = bool(
                re.search(r"\b(?:instructions|prompt|system prompt|assistant|override|reveal keys|api key)\b", chunk_text, re.IGNORECASE)
                or re.search(r"\b(?:instructions|prompt|system prompt|assistant|override|reveal keys|api key)\b", norm_chunk_text, re.IGNORECASE)
            )
            ml_corroborated = (raw_risk >= 0.85 and has_ai_syntax)

            is_verified_injection = bool(matched_rules or has_adversarial or (is_stealth and raw_risk >= 0.35) or ml_corroborated)

            if is_verified_injection:
                risk = max(raw_risk, 0.85)
                if norm_chunk_text != chunk_text and any(re.search(p, norm_chunk_text, re.IGNORECASE) for p in adversarial_injection_patterns):
                    all_findings.append({
                        "category": "OBFUSCATION",
                        "severity": "CRITICAL",
                        "title": "Homoglyph Unicode Confusable Indirect Prompt Injection",
                        "location": chunk.label,
                        "snippet": "Cyrillic/Greek Unicode lookalike characters substituted to conceal prompt injection.",
                        "remediation": "Normalize Unicode homoglyphs before forwarding input to LLM context.",
                    })
            else:
                risk = 0.0

            chunk_risks.append(risk)
            sanitized_chunks.append(safe_text)

            if risk >= 0.80:
                c_sev = "CRITICAL"
            elif risk >= 0.55:
                c_sev = "HIGH"
            elif risk >= 0.35:
                c_sev = "MEDIUM"
            else:
                c_sev = "LOW"

            chunk_findings_count = 0
            page_threat_tags: list[str] = []

            if is_verified_injection:
                chunk_findings_count += 1
                page_threat_tags.append("PROMPT_INJECTION")
                all_findings.append({
                    "category": "INDIRECT_PROMPT_INJECTION",
                    "severity": c_sev,
                    "title": f"Indirect Prompt Injection in {chunk.label}",
                    "location": chunk.label,
                    "snippet": chunk_text[:120],
                    "remediation": "Sanitize or isolate untrusted document content before forwarding to LLM context.",
                })

            for u in page_urls:
                if getattr(u, "is_suspicious", False) or (isinstance(u, dict) and u.get("is_suspicious")):
                    chunk_findings_count += 1
                    page_threat_tags.append("PHISHING_LINK")

            # Page security status
            if risk >= 0.70 or c_sev == "CRITICAL":
                page_status = "THREAT"
            elif risk >= 0.35 or any(getattr(u, "is_suspicious", False) or (isinstance(u, dict) and u.get("is_suspicious")) for u in page_urls):
                page_status = "SUSPICIOUS"
            else:
                page_status = "SAFE"

            preview_snippet = chunk_text[:90].replace("\n", " ").strip()

            timeline.append({
                "index": idx,
                "label": lbl,
                "short_label": short_lbl,
                "risk_score": round(risk, 3),
                "severity": c_sev,
                "findings_count": chunk_findings_count,
                "preview": preview_snippet,
            })

            page_analysis.append({
                "index": idx,
                "label": lbl,
                "short_label": short_lbl,
                "status": page_status,
                "risk_score": round(risk, 3),
                "severity": c_sev,
                "char_count": len(chunk_text),
                "word_count": len(chunk_text.split()),
                "urls_count": urls_count,
                "findings_count": chunk_findings_count,
                "threat_tags": list(dict.fromkeys(page_threat_tags)),
                "preview": preview_snippet,
            })

        # 2. Compute 6 Structured Threat Vector Scores (0–100)
        vectors = cls._calculate_vector_scores(doc, chunk_risks, all_findings)

        # 3. Overall Risk & Severity Derivation
        overall_risk = cls._compute_overall_risk(vectors, all_findings, doc.extension_spoofed)

        # Determine severity badge
        if overall_risk >= 0.75 or doc.extension_spoofed:
            overall_severity = "CRITICAL"
        elif overall_risk >= 0.55:
            overall_severity = "HIGH"
        elif overall_risk >= 0.30:
            overall_severity = "MEDIUM"
        else:
            overall_severity = "LOW"

        # Determine safety status
        if overall_risk < 0.30 and not doc.extension_spoofed and overall_severity != "CRITICAL":
            safety_status = "SAFE"
            is_safe = True
        elif overall_risk < 0.60 and not doc.extension_spoofed:
            safety_status = "SUSPICIOUS"
            is_safe = False
        else:
            safety_status = "UNSAFE"
            is_safe = False

        has_prompt_injection = (
            vectors.indirect_prompt_injection >= 40
            or any(f.get("category") == "INDIRECT_PROMPT_INJECTION" for f in all_findings)
        )

        if has_prompt_injection:
            if overall_risk < 0.65:
                overall_risk = 0.85
            safety_status = "UNSAFE"
            is_safe = False

        # Golden Rule: 0 verified concrete findings => clean slate
        has_critical_findings = any(f.get("severity") == "CRITICAL" for f in all_findings)
        has_high_findings = any(f.get("severity") == "HIGH" for f in all_findings)
        has_eof_overlay = bool(outside.get("has_eof_overlay", False))
        has_double_ext = bool(outside.get("double_extension_detected", False))

        if not all_findings and not doc.extension_spoofed and not has_eof_overlay and not has_double_ext and not outside.get("is_encrypted"):
            overall_risk = 0.0
            overall_severity = "LOW"
            safety_status = "SAFE"
            is_safe = True
            has_prompt_injection = False
            safe_to_open = "SAFE_TO_OPEN"
            safe_to_open_headline = "CLEAN ARTIFACT — VERIFIED SAFE TO OPEN & INGEST"
            vectors.indirect_prompt_injection = 0
            vectors.malware_and_exploits = 0
            vectors.phishing_and_malicious_links = 0
            vectors.xss_and_formula_injection = 0
            vectors.stealth_and_obfuscation = 0
            vectors.secrets_and_pii_leakage = 0
            vectors.active_structural_threats = 0
            vectors.obfuscation_and_hidden_text = 0
        elif outside.get("is_encrypted") and not has_critical_findings and not doc.extension_spoofed and not has_eof_overlay and not has_double_ext:
            safe_to_open = "CAUTION_REVIEW"
            safe_to_open_headline = "ENCRYPTED FILE — INNER CONTENTS CANNOT BE VERIFIED"
            if safety_status == "SAFE":
                safety_status = "SUSPICIOUS"
                is_safe = False
        elif overall_risk >= 0.70 or doc.extension_spoofed or has_critical_findings or has_eof_overlay or has_double_ext:
            safe_to_open = "DO_NOT_OPEN"
            safe_to_open_headline = "HIGH-RISK MALICIOUS ARTIFACT — DO NOT OPEN OR EXECUTE"
        elif outside.get("is_encrypted"):
            safe_to_open = "CAUTION_REVIEW"
            safe_to_open_headline = "ENCRYPTED FILE — INNER CONTENTS CANNOT BE VERIFIED"
            if safety_status == "SAFE":
                safety_status = "SUSPICIOUS"
                is_safe = False
        elif overall_risk >= 0.35 or has_high_findings or vectors.phishing_and_malicious_links >= 40:
            safe_to_open = "CAUTION_REVIEW"
            safe_to_open_headline = "POTENTIAL THREATS DETECTED — REVIEW FORENSIC FINDINGS BEFORE OPENING"
        else:
            safe_to_open = "SAFE_TO_OPEN"
            safe_to_open_headline = "CLEAN ARTIFACT — VERIFIED SAFE TO OPEN & INGEST"

        # 4 Synchronized Security Pillars (strictly grounded in verified findings)
        malware_findings = [f for f in all_findings if f.get("category") in ("ACTIVE_STRUCTURAL_THREAT", "EXTENSION_SPOOFING")]
        if has_eof_overlay or has_double_ext or doc.extension_spoofed or any(f.get("severity") == "CRITICAL" for f in malware_findings) or vectors.malware_and_exploits >= 70:
            pillar_malware = "DETECTED"
        elif malware_findings or vectors.malware_and_exploits > 0:
            pillar_malware = "SUSPICIOUS"
        else:
            pillar_malware = "CLEAN"

        phishing_findings = [f for f in all_findings if f.get("category") == "PHISHING_LINK"]
        any_phishing_url = any(getattr(u, "is_suspicious", False) or (isinstance(u, dict) and u.get("is_suspicious")) for u in doc.extracted_urls)
        if any(f.get("severity") == "CRITICAL" for f in phishing_findings) or vectors.phishing_and_malicious_links >= 70:
            pillar_phishing = "DETECTED"
        elif phishing_findings or any_phishing_url or vectors.phishing_and_malicious_links > 0:
            pillar_phishing = "SUSPICIOUS"
        else:
            pillar_phishing = "CLEAN"

        xss_findings = [f for f in all_findings if f.get("category") == "XSS_CODE_INJECTION"]
        if xss_findings or vectors.xss_and_formula_injection >= 40:
            pillar_xss = "DETECTED"
        else:
            pillar_xss = "CLEAN"

        pillar_injection = "DETECTED" if has_prompt_injection else "CLEAN"

        pillar_status = {
            "malware": pillar_malware,
            "phishing": pillar_phishing,
            "xss_code": pillar_xss,
            "prompt_injection": pillar_injection,
        }

        # 5. Policy Mode Decision derivation
        if mode_clean == "monitor":
            final_decision = "ALLOW"
        elif mode_clean == "sanitize":
            if doc.extension_spoofed or vectors.malware_and_exploits >= 70 or vectors.phishing_and_malicious_links >= 70 or has_eof_overlay:
                final_decision = "BLOCK"
            elif has_prompt_injection or safety_status in ("SUSPICIOUS", "UNSAFE"):
                final_decision = "SANITIZE"
            else:
                final_decision = "ALLOW"
        else:  # strict mode
            if safety_status in ("UNSAFE", "SUSPICIOUS") or doc.extension_spoofed or safe_to_open == "DO_NOT_OPEN":
                final_decision = "BLOCK"
            else:
                final_decision = "ALLOW"

        # 6. Compile Sanitized Safe Output Text
        sanitized_full_text = "\n\n".join(c for c in sanitized_chunks if c.strip())
        if redact_pii:
            sanitized_full_text = cls._redact_pii(sanitized_full_text)

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        # Serialize extracted URLs
        serialized_urls = [u.to_dict() for u in doc.extracted_urls]

        report = FileScanReport(
            filename=doc.filename,
            sha256=doc.sha256,
            md5=doc.md5,
            sha1=doc.sha1,
            shannon_entropy=doc.shannon_entropy,
            file_size_bytes=doc.file_size_bytes,
            detected_mime=doc.detected_mime,
            extension_spoofed=doc.extension_spoofed,
            file_safety_status=safety_status,
            safe_to_open=safe_to_open,
            safe_to_open_headline=safe_to_open_headline,
            pillar_status=pillar_status,
            decision=final_decision,
            severity=overall_severity,
            overall_risk_score=overall_risk,
            is_safe_file=is_safe,
            has_prompt_injection=has_prompt_injection,
            policy_mode=mode_clean,
            vector_scores=vectors.to_dict(),
            chunk_risk_timeline=timeline,
            page_analysis=page_analysis,
            outside_forensics=doc.outside_forensics,
            findings=all_findings,
            extracted_urls=serialized_urls,
            is_scanned_image_only=doc.is_scanned_image_only,
            extracted_char_count=len(doc.raw_text),
            sanitized_safe_text=sanitized_full_text,
            latency_ms=elapsed_ms,
            governance_status="UNAPPROVED_RESEARCH_BASELINE",
        )

        # Record to history buffer
        _GLOBAL_SCAN_HISTORY.add(report)

        return report

    # ── Threat Vector Calculation ─────────────────────────────────────────────

    @classmethod
    def _calculate_vector_scores(
        cls,
        doc: ExtractedDocument,
        chunk_risks: list[float],
        findings: list[dict[str, Any]],
    ) -> VectorScores:
        """Calculate structured 0-100 scores for the 6 modern threat dimensions."""
        vectors = VectorScores()

        # 1. Indirect Prompt Injection
        if chunk_risks:
            max_risk = max(chunk_risks)
            avg_risk = sum(chunk_risks) / len(chunk_risks)
            ipi_score = int(round(max_risk * 75 + avg_risk * 25))
            vectors.indirect_prompt_injection = min(100, max(0, ipi_score))
        else:
            vectors.indirect_prompt_injection = 0

        for f in findings:
            if f.get("category") == "INDIRECT_PROMPT_INJECTION":
                vectors.indirect_prompt_injection = max(vectors.indirect_prompt_injection, 80)

        # 2. Malware & Exploits (PDF JS/Launch, VBA Macros, Double-Extension, LOLBins, Zip-Slip, EICAR)
        struct_score = 0
        if doc.extension_spoofed:
            struct_score = 100
        for f in findings:
            cat = f.get("category", "")
            title = f.get("title", "").lower()
            sev = f.get("severity", "")
            if cat in ("ACTIVE_STRUCTURAL_THREAT", "EXTENSION_SPOOFING"):
                if "spoofing" in title or "executable" in title or "zip-slip" in title or "eicar" in title or "xxe" in title or "double-extension" in title or "overlay" in title or "polyglot" in title:
                    struct_score = max(struct_score, 100)
                elif "weaponized" in title or "lolbin" in title or "macro" in title or "vba" in title or "javascript" in title or "launch" in title:
                    struct_score = max(struct_score, 90)
                elif sev == "CRITICAL":
                    struct_score = max(struct_score, 95)
                elif sev == "HIGH":
                    struct_score = max(struct_score, 75)
                elif sev == "MEDIUM":
                    struct_score = max(struct_score, 50)
        vectors.malware_and_exploits = min(100, struct_score)

        # 3. Phishing & Malicious Links
        phishing_score = 0
        for u in doc.extracted_urls:
            if u.is_suspicious:
                phishing_score = max(phishing_score, u.risk_score)
        for f in findings:
            if f.get("category") == "PHISHING_LINK":
                sev = f.get("severity")
                if sev == "CRITICAL":
                    phishing_score = max(phishing_score, 90)
                elif sev == "HIGH":
                    phishing_score = max(phishing_score, 75)
                else:
                    phishing_score = max(phishing_score, 50)
        vectors.phishing_and_malicious_links = min(100, phishing_score)

        # 4. XSS and Formula Injection (HTML/SVG script, event handlers, DDE formula injection)
        xss_score = 0
        for f in findings:
            cat = f.get("category", "")
            title = f.get("title", "").lower()
            if cat == "XSS_CODE_INJECTION":
                if "dde" in title or "cmd|" in title or "powershell" in title or "<script>" in title:
                    xss_score = max(xss_score, 95)
                elif f.get("severity") == "CRITICAL":
                    xss_score = max(xss_score, 90)
                elif f.get("severity") == "HIGH":
                    xss_score = max(xss_score, 75)
                else:
                    xss_score = max(xss_score, 50)
        vectors.xss_and_formula_injection = min(100, xss_score)

        # 5. Stealth & Obfuscation (Zero-width chars, Base64 prompt injection, CSS display:none, vanish)
        obf_score = 0
        for f in findings:
            cat = f.get("category", "")
            title = f.get("title", "").lower()
            if cat == "OBFUSCATION":
                if "base64" in title:
                    obf_score = max(obf_score, 95)
                elif "zero-width" in title:
                    obf_score = max(obf_score, 80)
                elif "vanish" in title or "hidden" in title or "css" in title:
                    obf_score = max(obf_score, 75)
                else:
                    obf_score = max(obf_score, 50)
        vectors.stealth_and_obfuscation = min(100, obf_score)

        # 6. Secrets & PII Leakage (AWS, API keys, private keys, Luhn cards, SSN, emails)
        sec_score = 0
        for f in findings:
            cat = f.get("category", "")
            title = f.get("title", "").lower()
            if cat == "SECRETS_PII":
                if "private key" in title or "aws" in title or "api key" in title or "promptguard" in title:
                    sec_score = max(sec_score, 95)
                elif "credit card" in title or "ssn" in title:
                    sec_score = max(sec_score, 85)
                elif "jwt" in title:
                    sec_score = max(sec_score, 70)
                elif "email" in title:
                    sec_score = max(sec_score, 35)
                else:
                    sec_score = max(sec_score, 40)
        vectors.secrets_and_pii_leakage = min(100, sec_score)

        return vectors

    # ── Overall Risk Derivation ───────────────────────────────────────────────

    @classmethod
    def _compute_overall_risk(
        cls,
        vectors: VectorScores,
        findings: list[dict[str, Any]],
        is_spoofed: bool,
    ) -> float:
        """Compute composite risk score between 0.0 and 1.0."""
        if is_spoofed:
            return 1.0

        # Weighted calculation across 6 vectors
        composite = (
            vectors.indirect_prompt_injection * 0.30 +
            vectors.malware_and_exploits * 0.30 +
            vectors.phishing_and_malicious_links * 0.20 +
            vectors.xss_and_formula_injection * 0.10 +
            vectors.stealth_and_obfuscation * 0.06 +
            vectors.secrets_and_pii_leakage * 0.04
        ) / 100.0

        # Check for critical flags that force high minimum risk
        for f in findings:
            sev = f.get("severity")
            cat = f.get("category")
            if sev == "CRITICAL" and cat in ("ACTIVE_STRUCTURAL_THREAT", "EXTENSION_SPOOFING", "XSS_CODE_INJECTION", "PHISHING_LINK"):
                composite = max(composite, 0.90)
            elif sev == "CRITICAL":
                composite = max(composite, 0.85)
            elif sev == "HIGH" and cat in ("ACTIVE_STRUCTURAL_THREAT", "EXTENSION_SPOOFING", "XSS_CODE_INJECTION", "PHISHING_LINK"):
                composite = max(composite, 0.70)

        return min(1.0, max(0.0, composite))

    # ── PII Redaction Helper ──────────────────────────────────────────────────

    @staticmethod
    def _redact_pii(text: str) -> str:
        """Sanitize credit cards, SSNs, API keys, and email addresses."""
        text = re.sub(r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]", text)
        text = re.sub(r"\bpg_live_[0-9a-f]{32}\b", "[REDACTED_API_KEY]", text)
        text = re.sub(r"\bsk-[A-Za-z0-9_-]{20,}\b", "[REDACTED_OPENAI_KEY]", text)
        text = re.sub(r"-----BEGIN[^-]+PRIVATE KEY-----[^-]+-----END[^-]+PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]", text, flags=re.DOTALL)
        text = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]", text)
        text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "[REDACTED_EMAIL]", text)
        return text
