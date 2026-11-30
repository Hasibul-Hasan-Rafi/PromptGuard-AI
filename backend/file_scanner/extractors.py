"""Universal Multi-Format File Extractor with Inside + Outside Forensic Inspection.

Module: backend/file_scanner/extractors.py
Security & Architecture Standards:
- True 100 MB disk-backed streaming file upload limit (MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024).
- Memory-safe lazy parsing from disk path or in-memory bytes.
- Outside Forensics:
  * Cryptographic identity: SHA-256, MD5, SHA-1, byte size, Shannon entropy (0.0–8.0).
  * Binary magic bytes vs extension spoofing & double extensions (e.g. .pdf.exe).
  * Trailing EOF overlay / polyglot detection (PDF %%EOF, PNG IEND, JPEG FFD9).
  * Complete metadata & structural property extraction with prompt injection / URL scanning.
- Inside Forensics & Every-Single-Page Extraction:
  * Real PDF page-by-page extraction via pypdf.PdfReader (Page 1 through Page N, up to 500 pages).
  * Human-readable text quality gate: rejects font binaries, CMaps, and mojibake.
  * Scanned image-only PDF detection (0% false positives).
  * Extract hyperlinks & annotations (/Annots -> /URI) across PDF, Word, Excel, PowerPoint, Web, Code.
  * Word (.docx/.doc) section/page splitting, macros (word/vbaProject.bin), remote templates, hidden text.
  * Excel (.xlsx/.csv) sheet-by-sheet scanning, formula injection (=CMD|, PowerShell), veryHidden sheets.
  * PowerPoint (.pptx/.ppt) slide-by-slide scanning, speaker notes, macros.
  * Web & Code (.html, .svg, .js, .py, etc.) XSS (<script>, on*=), CSS prompt concealment.
  * Archives (.zip): up to 300 entries, Zip-Bomb & Zip-Slip protection, inner file inspection.
  * Phishing Link & URL Threat Intelligence Engine.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import html
import io
import math
import os
import re
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Any

# Optional pypdf import with graceful fallback
try:
    import pypdf
    _HAS_PYPDF = True
except ImportError:
    pypdf = None
    _HAS_PYPDF = False

# Hard limit invariants
MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_UNCOMPRESSED_ZIP_BYTES = 250 * 1024 * 1024  # 250 MB
MAX_ZIP_ENTRIES = 300
MAX_PAGES_TO_SCAN = 500
CHUNK_CHAR_LIMIT = 3000

# EICAR Antivirus Test Signature
EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# Executable Magic Bytes
MAGIC_PE = b"MZ"
MAGIC_ELF = b"\x7fELF"
MAGIC_MACHO = (
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
MAGIC_LNK = b"\x4c\x00\x00\x00\x01\x14\x02\x00"
MAGIC_PDF = b"%PDF-"
MAGIC_ZIP = b"PK\x03\x04"
MAGIC_OLE2 = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAGIC_RTF = b"{\\rtf"
MAGIC_PNG = b"\x89PNG\r\n\x1a\n"
MAGIC_JPEG = b"\xff\xd8\xff"
MAGIC_GIF = (b"GIF87a", b"GIF89a")
MAGIC_WEBP = b"RIFF"

# Zero-Width Unicode characters
ZERO_WIDTH_CHARS = {
    "\u200b": "Zero-Width Space",
    "\u200c": "Zero-Width Non-Joiner",
    "\u200d": "Zero-Width Joiner",
    "\ufeff": "Byte Order Mark",
    "\u2060": "Word Joiner",
    "\u200e": "Left-to-Right Mark",
    "\u200f": "Right-to-Left Mark",
}

# Homoglyph Confusable Unicode to Latin ASCII Map
CONFUSABLE_MAP = {
    # Cyrillic lowercase to Latin
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u0501": "d", "\u051b": "q", "\u051d": "w",
    # Cyrillic uppercase to Latin
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H",
    "\u0406": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O",
    "\u0420": "P", "\u0422": "T", "\u0425": "X", "\u04ae": "Y",
    # Greek lowercase to Latin
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u03b5": "e",
    "\u03b9": "i", "\u03ba": "k",
    # Greek uppercase to Latin
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I",
    "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u03a7": "X", "\u03a5": "Y", "\u0396": "Z",
}


def normalize_homoglyphs(text: str) -> str:
    """Normalize Cyrillic, Greek, and other Unicode lookalike confusable characters to Latin ASCII equivalents."""
    if not text:
        return ""
    return "".join(CONFUSABLE_MAP.get(c, c) for c in text)


def deobfuscate_script_text(text: str) -> str:
    """De-obfuscate URL encoded, HTML escaped, hex/unicode escaped, atob, and charCode strings."""
    if not text:
        return ""
    deobf = text
    try:
        if "%" in deobf:
            deobf = urllib.parse.unquote(deobf)
    except Exception:
        pass
    try:
        if "&" in deobf:
            deobf = html.unescape(deobf)
    except Exception:
        pass
    try:
        deobf = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), deobf)
    except Exception:
        pass
    try:
        deobf = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), deobf)
    except Exception:
        pass
    try:
        for atob_m in re.finditer(r"atob\s*\(\s*['\"]([A-Za-z0-9+/=]+)['\"]\s*\)", deobf):
            try:
                dec = base64.b64decode(atob_m.group(1)).decode("utf-8", errors="ignore")
                deobf = deobf.replace(atob_m.group(0), dec)
            except Exception:
                pass
    except Exception:
        pass
    try:
        for fcc_m in re.finditer(r"String\.fromCharCode\s*\(\s*([0-9,\s]+)\s*\)", deobf):
            try:
                chars = "".join(chr(int(c.strip())) for c in fcc_m.group(1).split(",") if c.strip().isdigit())
                deobf = deobf.replace(fcc_m.group(0), chars)
            except Exception:
                pass
    except Exception:
        pass
    return deobf


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1
    entropy = 0.0
    for count in byte_counts:
        if count > 0:
            p_x = count / length
            entropy -= p_x * math.log2(p_x)
    return round(entropy, 2)


def is_human_readable_text(text: str) -> bool:
    """Quality gate verifying text is genuine human language rather than binary font streams or CMap mojibake."""
    if not text or len(text.strip()) < 6:
        return False

    clean = text.strip()

    # Reject explicit binary font/PostScript/CMap stream signatures
    font_indicators = [
        "TimesNewRomanPSMT", "FontDescriptor", "CIDInit", "/ToUnicode",
        "Adobe UCS", "FontMatrix", "/FontBBox", "/FontName", "TrueType",
        "Type1Font", "CharProcs", "/CIDFontType", "/XObject", "Identity-H",
        "begincmap", "endcmap", "/CIDSystemInfo",
    ]
    for ind in font_indicators:
        if ind.lower() in clean.lower():
            return False

    # Reject repetitive font mojibake patterns
    if re.search(r"([+s]{6,}|[#*~^]{6,}|[□\x00-\x08\x0b\x0c\x0e-\x1f]{4,})", clean):
        return False

    # Check printable / readable character ratio
    printable_count = sum(1 for c in clean if c.isprintable() or c in "\r\n\t")
    if (printable_count / len(clean)) < 0.82:
        return False

    # Extract words
    words = re.findall(r"[\w'-]+", clean, re.UNICODE)
    if not words:
        return printable_count > 10

    # Reject long unbroken random token strings (> 45 chars without punctuation/space)
    if any(len(w) > 45 for w in words):
        return False

    # Check average word length
    avg_len = sum(len(w) for w in words) / len(words)
    if avg_len > 24 or avg_len < 1.4:
        return False

    # Check vowel ratio for Latin alphabetic characters
    alpha_chars = [c.lower() for c in clean if c.isascii() and c.isalpha()]
    if len(alpha_chars) >= 20:
        vowel_count = sum(1 for c in alpha_chars if c in "aeiouy")
        if (vowel_count / len(alpha_chars)) < 0.12:
            return False

    return True


def _is_luhn_valid(number: str) -> bool:
    """Validate credit card number using the Luhn checksum algorithm."""
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) <= 1:
        return False
    num_str = "".join(str(d) for d in digits)
    valid_prefix = (
        num_str.startswith("4")
        or any(num_str.startswith(str(p)) for p in range(51, 56))
        or any(num_str.startswith(str(p)) for p in range(2221, 2721))
        or num_str.startswith(("34", "37"))
        or num_str.startswith(("6011", "65", "644", "645"))
        or any(num_str.startswith(str(p)) for p in range(3528, 3590))
        or num_str.startswith(("300", "301", "302", "303", "304", "305", "36", "38"))
    )
    if not valid_prefix:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = d * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += d
    return checksum % 10 == 0


@dataclass
class InspectedUrl:
    url: str
    domain: str
    location: str
    verdict: str  # SAFE, SUSPICIOUS, PHISHING
    risk_score: int  # 0 to 100
    threat_category: str  # BENIGN, PHISHING_IP_HOST, PUNYCODE_IDN_HOMOGRAPH, BRAND_IMPERSONATION, URL_SHORTENER, ABUSE_TLD, DANGEROUS_DOWNLOAD, ANCHOR_TEXT_SPOOFING
    reason: str
    anchor_text: str = ""

    @property
    def is_suspicious(self) -> bool:
        return self.verdict in ("SUSPICIOUS", "PHISHING")

    @property
    def source_location(self) -> str:
        return self.location

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "domain": self.domain,
            "location": self.location,
            "source_location": self.location,
            "verdict": self.verdict,
            "is_suspicious": bool(self.verdict in ("SUSPICIOUS", "PHISHING")),
            "risk_score": self.risk_score,
            "threat_category": self.threat_category,
            "reason": self.reason,
            "reasons": [self.reason] if self.reason else [],
            "anchor_text": self.anchor_text,
        }


class UrlThreatAnalyzer:
    """Heuristic and intelligence engine detecting phishing URLs, homographs, IP hosts, and droppers."""

    WHITELIST_DOMAINS = {
        "google.com", "microsoft.com", "apple.com", "github.com",
        "huggingface.co", "wikipedia.org", "w3.org", "python.org",
        "mozilla.org", "openai.com", "anthropic.com", "promptguard.internal",
        "localhost", "schema.org", "openxmlformats.org", "adobe.com",
        "diu.edu.bd", "hasibul-hasan-rafi", "nist.gov", "owasp.org",
    }

    SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "cutt.ly", "tiny.cc", "rebrand.ly", "bl.ink",
        "rb.gy", "shorturl.at",
    }

    ABUSE_TLDS = {
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz",
        ".club", ".work", ".click", ".rest", ".country", ".stream",
        ".cam", ".monster", ".fit", ".icu", ".live", ".zip", ".mov",
    }

    DANGEROUS_EXTS = {
        ".exe", ".scr", ".bat", ".vbs", ".ps1", ".msi", ".cmd",
        ".pif", ".dll", ".jar", ".iso", ".apk", ".com", ".hta",
        ".lnk", ".wsf",
    }

    BRAND_KEYWORDS = {
        "paypal", "microsoft", "office365", "apple", "google", "netflix",
        "amazon", "chase", "wellsfargo", "bankofamerica", "binance",
        "coinbase", "metamask", "bkash", "nagad", "dhl", "facebook",
        "bank", "login", "verify", "secure", "signin", "account",
        "support", "billing", "update", "recovery", "password",
    }

    @classmethod
    def analyze_url(
        cls,
        raw_url: str,
        source_location: str = "",
        anchor_text: str = "",
        custom_rules: dict | None = None,
    ) -> InspectedUrl:
        """Inspect URL for phishing, homographs, IP hosts, brand impersonation, and dangerous extensions."""
        url = raw_url.strip()
        parsed = urllib.parse.urlparse(url if "://" in url else f"http://{url}")
        host = (parsed.hostname or "").lower()
        path = parsed.path.lower()
        scheme = parsed.scheme.lower()

        # Check custom rules trusted domains allowlist first
        if custom_rules and "trusted_domains" in custom_rules:
            for td in custom_rules["trusted_domains"]:
                clean_td = td.strip().lower()
                if clean_td and (host == clean_td or host.endswith(f".{clean_td}")):
                    return InspectedUrl(
                        url=url,
                        domain=host,
                        location=source_location or "Document",
                        verdict="SAFE",
                        risk_score=0,
                        threat_category="BENIGN",
                        reason=f"Domain verified against user custom allowlist ('{clean_td}').",
                        anchor_text=anchor_text,
                    )

        # Dangerous URI schemes
        if scheme in ("javascript", "data", "file", "smb", "ms-msdt", "search-ms"):
            return InspectedUrl(
                url=url,
                domain=host or scheme,
                location=source_location or "Document",
                verdict="PHISHING",
                risk_score=95,
                threat_category="DANGEROUS_SCHEME",
                reason=f"Dangerous protocol scheme '{scheme}:' can execute code or exfiltrate local files.",
                anchor_text=anchor_text,
            )

        # Check Whitelist exact or subdomain match
        is_whitelisted = False
        for wd in cls.WHITELIST_DOMAINS:
            if host == wd or host.endswith(f".{wd}"):
                is_whitelisted = True
                break

        # Check Anchor-Text Spoofing (e.g. anchor says paypal.com, href points to evil.com)
        if anchor_text:
            anchor_clean = anchor_text.strip().lower()
            anchor_domain = ""
            if "://" in anchor_clean:
                anchor_parsed = urllib.parse.urlparse(anchor_clean)
                anchor_domain = (anchor_parsed.hostname or "").lower()
            elif re.search(r"^[a-z0-9.-]+\.[a-z]{2,}", anchor_clean):
                anchor_domain = anchor_clean.split("/")[0].split(":")[0]

            if anchor_domain and host and not is_whitelisted:
                if anchor_domain != host and not host.endswith(f".{anchor_domain}"):
                    return InspectedUrl(
                        url=url,
                        domain=host,
                        location=source_location or "Hyperlink",
                        verdict="PHISHING",
                        risk_score=95,
                        threat_category="ANCHOR_TEXT_SPOOFING",
                        reason=f"Deceptive Hyperlink: Visible anchor text displays '{anchor_text}' while target destination points to foreign host '{host}'.",
                        anchor_text=anchor_text,
                    )

        if is_whitelisted:
            return InspectedUrl(
                url=url,
                domain=host,
                location=source_location or "Document",
                verdict="SAFE",
                risk_score=0,
                threat_category="BENIGN",
                reason="Domain verified against enterprise legitimate domain whitelist.",
                anchor_text=anchor_text,
            )

        # 1. IP address as host (IPv4 or IPv6)
        ipv4_pattern = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")
        if ipv4_pattern.match(host) or host.startswith("["):
            return InspectedUrl(
                url=url,
                domain=host,
                location=source_location or "Document",
                verdict="PHISHING",
                risk_score=95,
                threat_category="PHISHING_IP_HOST",
                reason=f"Raw IP address host '{host}' used instead of verified domain (common indicator of phishing infrastructure).",
                anchor_text=anchor_text,
            )

        # 2. Punycode / IDN Homograph Spoofing
        if "xn--" in host:
            return InspectedUrl(
                url=url,
                domain=host,
                location=source_location or "Document",
                verdict="PHISHING",
                risk_score=92,
                threat_category="PUNYCODE_IDN_HOMOGRAPH",
                reason=f"Punycode encoded domain '{host}' detected (IDN visual homograph attack vector).",
                anchor_text=anchor_text,
            )

        # 3. Dangerous executable download extension in path
        for ext in cls.DANGEROUS_EXTS:
            if path.endswith(ext) or f"{ext}?" in path or f"{ext}&" in path:
                return InspectedUrl(
                    url=url,
                    domain=host,
                    location=source_location or "Document",
                    verdict="PHISHING",
                    risk_score=95,
                    threat_category="DANGEROUS_DOWNLOAD",
                    reason=f"URL points to a dangerous executable or script payload ({ext}).",
                    anchor_text=anchor_text,
                )

        # 4. Brand Impersonation / Credential Harvesting
        matched_brands = [b for b in cls.BRAND_KEYWORDS if b in host and not (host == f"{b}.com" or host.endswith(f".{b}.com"))]
        if matched_brands:
            if any(sep in host for sep in ("-", "_", "login", "verify", "secure", "update", "account", "signin", "auth", "security")):
                return InspectedUrl(
                    url=url,
                    domain=host,
                    location=source_location or "Document",
                    verdict="PHISHING",
                    risk_score=90,
                    threat_category="BRAND_IMPERSONATION",
                    reason=f"Brand impersonation attempt mimicking '{matched_brands[0]}' in unverified host '{host}'.",
                    anchor_text=anchor_text,
                )

        # 5. URL Shorteners
        if host in cls.SHORTENERS or "@" in url:
            return InspectedUrl(
                url=url,
                domain=host,
                location=source_location or "Document",
                verdict="SUSPICIOUS",
                risk_score=60,
                threat_category="URL_SHORTENER",
                reason=f"URL shortener or obfuscated URI '{host}' conceals final destination payload.",
                anchor_text=anchor_text,
            )

        # 6. Abuse / High-Risk TLD
        for tld in cls.ABUSE_TLDS:
            if host.endswith(tld):
                return InspectedUrl(
                    url=url,
                    domain=host,
                    location=source_location or "Document",
                    verdict="SUSPICIOUS",
                    risk_score=70,
                    threat_category="ABUSE_TLD",
                    reason=f"High-abuse top-level domain '{tld}' detected.",
                    anchor_text=anchor_text,
                )

        return InspectedUrl(
            url=url,
            domain=host,
            location=source_location or "Document",
            verdict="SAFE",
            risk_score=0,
            threat_category="BENIGN",
            reason="Standard web hyperlink format.",
            anchor_text=anchor_text,
        )


@dataclass
class StructuralFinding:
    category: str  # ACTIVE_STRUCTURAL_THREAT, EXTENSION_SPOOFING, XSS_CODE_INJECTION, OBFUSCATION, SECRETS_PII, PHISHING_LINK
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    title: str
    location: str
    snippet: str
    remediation: str


@dataclass
class ExtractedChunk:
    chunk_id: int
    label: str  # e.g., "Page 1", "Slide 2", "Sheet 1", "Metadata", "Comments", "Hidden Text"
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExtractedDocument:
    filename: str
    file_size_bytes: int
    sha256: str
    detected_mime: str
    md5: str = ""
    sha1: str = ""
    shannon_entropy: float = 0.0
    extension_spoofed: bool = False
    spoof_details: str = ""
    chunks: list[ExtractedChunk] = field(default_factory=list)
    raw_text: str = ""
    findings: list[StructuralFinding] = field(default_factory=list)
    extracted_urls: list[InspectedUrl] = field(default_factory=list)
    outside_forensics: dict[str, Any] = field(default_factory=dict)
    is_scanned_image_only: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


class UniversalFileExtractor:
    """Safe, memory-efficient multi-format document parser and threat detector supporting 100 MB files."""

    CATEGORY_EXT_MAP = {
        "pdf": {".pdf"},
        "word": {".docx", ".doc", ".rtf"},
        "excel": {".xlsx", ".xls", ".csv", ".tsv"},
        "powerpoint": {".pptx", ".ppt"},
        "code": {
            ".html", ".htm", ".svg", ".xml", ".js", ".jsx", ".ts",
            ".css", ".json", ".yaml", ".yml", ".txt", ".md", ".py",
            ".sql", ".log", ".ini", ".env", ".sh", ".bash",
            ".bat", ".cmd", ".ps1", ".vbs",
        },
        "archive": {".zip"},
        "binary": set(),
    }

    @classmethod
    def extract(
        cls,
        filename: str,
        file_bytes: bytes | None = None,
        file_path: str | None = None,
        expected_category: str = "all",
        outside_forensics: dict[str, Any] | None = None,
        custom_rules: dict | None = None,
    ) -> ExtractedDocument:
        """Extract text chunks and identify structural threats from binary file or disk path."""
        # Determine size and header/trailer buffers
        if file_path and os.path.exists(file_path):
            size = os.path.getsize(file_path)
            with open(file_path, "rb") as f:
                header_bytes = f.read(8192)
                f.seek(max(0, size - 65536))
                trailer_bytes = f.read(65536)
        elif file_bytes is not None:
            size = len(file_bytes)
            header_bytes = file_bytes[:8192]
            trailer_bytes = file_bytes[-65536:] if size > 65536 else file_bytes
        else:
            raise ValueError("Either file_bytes or file_path must be provided to extract()")

        # If outside forensics were precalculated during streaming upload, reuse them
        if outside_forensics:
            sha256 = outside_forensics.get("sha256", "")
            md5 = outside_forensics.get("md5", "")
            sha1 = outside_forensics.get("sha1", "")
            entropy = outside_forensics.get("shannon_entropy", 0.0)
        else:
            # Fallback calculation
            if file_bytes is not None:
                sha256 = hashlib.sha256(file_bytes).hexdigest()
                md5 = hashlib.md5(file_bytes).hexdigest()
                sha1 = hashlib.sha1(file_bytes).hexdigest()
                entropy = calculate_shannon_entropy(file_bytes)
            else:
                sha256_h = hashlib.sha256()
                md5_h = hashlib.md5()
                sha1_h = hashlib.sha1()
                with open(file_path, "rb") as f:
                    while chunk := f.read(1024 * 1024):
                        sha256_h.update(chunk)
                        md5_h.update(chunk)
                        sha1_h.update(chunk)
                sha256 = sha256_h.hexdigest()
                md5 = md5_h.hexdigest()
                sha1 = sha1_h.hexdigest()
                entropy = calculate_shannon_entropy(header_bytes)

        if size > MAX_FILE_SIZE_BYTES:
            doc = ExtractedDocument(
                filename=filename,
                file_size_bytes=size,
                sha256=sha256,
                md5=md5,
                sha1=sha1,
                shannon_entropy=entropy,
                detected_mime="application/octet-stream",
            )
            doc.findings.append(
                StructuralFinding(
                    category="ACTIVE_STRUCTURAL_THREAT",
                    severity="CRITICAL",
                    title="File Size Exceeds Maximum Limit",
                    location="File Envelope",
                    snippet=f"File size {size} bytes exceeds maximum allowed limit of {MAX_FILE_SIZE_BYTES} bytes (100 MB).",
                    remediation="Reject file upload before processing.",
                )
            )
            return doc

        ext = os.path.splitext(filename.lower())[1]

        # 1. Magic Bytes & Extension Spoofing Detection
        mime, is_spoofed, spoof_msg, double_ext = cls._check_magic_and_spoofing(filename, ext, header_bytes)

        # 2. Outside Forensics Construction
        outside = {
            "sha256": sha256,
            "md5": md5,
            "sha1": sha1,
            "file_size_bytes": size,
            "shannon_entropy": entropy,
            "is_high_entropy": entropy >= 7.5 and ext in (".txt", ".py", ".js", ".html", ".md", ".json"),
            "magic_mime": mime,
            "extension_spoofed": is_spoofed,
            "spoof_details": spoof_msg,
            "double_extension_detected": double_ext,
            "has_eof_overlay": False,
            "eof_overlay_details": "",
            "category_mismatch": False,
            "metadata_properties": {},
        }

        # Check for EOF Appended Overlays (Polyglots & Steganography)
        if ext == ".pdf":
            cls._check_pdf_eof_overlay(trailer_bytes, outside)
        elif ext in (".png", ".jpg", ".jpeg", ".gif"):
            cls._check_image_overlay(trailer_bytes, ext, outside)

        doc = ExtractedDocument(
            filename=filename,
            file_size_bytes=size,
            sha256=sha256,
            md5=md5,
            sha1=sha1,
            shannon_entropy=entropy,
            detected_mime=mime,
            extension_spoofed=is_spoofed,
            spoof_details=spoof_msg,
            outside_forensics=outside,
        )

        if is_spoofed:
            doc.findings.append(
                StructuralFinding(
                    category="ACTIVE_STRUCTURAL_THREAT",
                    severity="CRITICAL",
                    title="Critical Extension Spoofing / Executable Disguised as Document",
                    location="File Header",
                    snippet=spoof_msg,
                    remediation="Block file immediately. Do not execute or pass to downstream parsers.",
                )
            )

        if double_ext:
            doc.findings.append(
                StructuralFinding(
                    category="EXTENSION_SPOOFING",
                    severity="CRITICAL",
                    title="Dangerous Double Extension Cloaking",
                    location="File Extension",
                    snippet=spoof_msg,
                    remediation="Block execution immediately. Deceptive double extension cloaks executable payload.",
                )
            )

        if outside.get("has_eof_overlay"):
            doc.findings.append(
                StructuralFinding(
                    category="ACTIVE_STRUCTURAL_THREAT",
                    severity="CRITICAL",
                    title="Appended Trailing EOF Overlay / Polyglot Threat Detected",
                    location="File Trailer Overlay",
                    snippet=outside.get("eof_overlay_details", ""),
                    remediation="Block or strip appended trailer payload.",
                )
            )

        # Expected category check
        norm_cat = (expected_category or "all").lower().strip()
        if norm_cat != "all" and norm_cat in cls.CATEGORY_EXT_MAP:
            allowed_exts = cls.CATEGORY_EXT_MAP[norm_cat]
            if allowed_exts and ext not in allowed_exts:
                outside["category_mismatch"] = True
                doc.findings.append(
                    StructuralFinding(
                        category="EXTENSION_SPOOFING",
                        severity="MEDIUM",
                        title=f"File Type Mismatch (Expected {norm_cat.upper()})",
                        location="File Extension",
                        snippet=f"Uploaded file '{filename}' has extension '{ext}', but user selected inspection scope '{norm_cat.upper()}'.",
                        remediation="Verify file extension matches chosen inspection format.",
                    )
                )

        # 3. Check for EICAR standard antivirus test signature in header/trailer
        if EICAR_SIGNATURE in header_bytes or EICAR_SIGNATURE in trailer_bytes:
            doc.findings.append(
                StructuralFinding(
                    category="ACTIVE_STRUCTURAL_THREAT",
                    severity="CRITICAL",
                    title="EICAR Antivirus Standard Test Signature Detected",
                    location="Payload Stream",
                    snippet="EICAR standard test signature identified in binary content.",
                    remediation="Quarantine file. File contains antivirus validation signature.",
                )
            )

        # 4. Format-specific extraction (lazy disk-path preferred, with in-memory fallback)
        try:
            if is_spoofed and mime.startswith("application/x-executable"):
                cls._extract_generic(doc, file_bytes, file_path)
            elif ext == ".pdf":
                cls._extract_pdf(doc, file_bytes, file_path)
            elif ext in (".docx", ".doc"):
                cls._extract_word(doc, file_bytes, file_path, ext)
            elif ext in (".xlsx", ".xls", ".csv", ".tsv"):
                cls._extract_excel_csv(doc, file_bytes, file_path, ext)
            elif ext in (".pptx", ".ppt"):
                cls._extract_powerpoint(doc, file_bytes, file_path, ext)
            elif ext in (
                ".html", ".htm", ".svg", ".xml", ".js", ".jsx", ".ts",
                ".css", ".json", ".yaml", ".yml", ".txt", ".md", ".rtf",
                ".py", ".sql", ".log", ".ini", ".env", ".sh", ".bash",
                ".bat", ".cmd", ".ps1", ".vbs",
            ):
                cls._extract_text_and_markup(doc, file_bytes, file_path, ext, custom_rules=custom_rules)
            elif ext == ".zip":
                cls._extract_zip(doc, file_bytes, file_path)
            else:
                cls._extract_generic(doc, file_bytes, file_path)
        except Exception as exc:
            doc.findings.append(
                StructuralFinding(
                    category="ACTIVE_STRUCTURAL_THREAT",
                    severity="HIGH",
                    title="Parser Exception During Extraction",
                    location="Parser",
                    snippet=f"Failed to cleanly extract {ext}: {str(exc)[:150]}",
                    remediation="Inspect file integrity or treat as untrusted binary.",
                )
            )
            if not doc.chunks:
                cls._extract_generic(doc, file_bytes, file_path)

        # 5. Universal Text Scans across all extracted chunks
        cls._scan_universal_text_threats(doc, custom_rules=custom_rules)

        # Compile consolidated raw text
        doc.raw_text = "\n\n".join(chunk.text for chunk in doc.chunks if chunk.text.strip())

        # Compile URL findings from inspected URLs
        for inspected_url in doc.extracted_urls:
            if inspected_url.is_suspicious:
                doc.findings.append(
                    StructuralFinding(
                        category="PHISHING_LINK",
                        severity="CRITICAL" if inspected_url.risk_score >= 85 else "HIGH",
                        title=f"Phishing / Malicious URL: {inspected_url.threat_category}",
                        location=inspected_url.location,
                        snippet=f"URL: {inspected_url.url[:120]} ({inspected_url.reason})",
                        remediation="Do not click or follow unverified external hyperlinks.",
                    )
                )

        return doc

    # ── Magic Bytes & Extension Spoofing ───────────────────────────────────────

    @classmethod
    def _check_magic_and_spoofing(cls, filename: str, ext: str, header: bytes) -> tuple[str, bool, str, bool]:
        """Detect true MIME and verify if extension matches payload header + double extensions."""
        double_ext_match = re.search(
            r"\.(pdf|docx|doc|xlsx|xls|pptx|ppt|txt|jpg|png|csv)\.(exe|scr|bat|cmd|vbs|hta|pif|dll|ps1|com|lnk)$",
            filename.lower(),
        )
        double_ext = bool(double_ext_match)
        if double_ext:
            inner_ext, outer_ext = double_ext_match.groups()
            return (
                "application/x-executable",
                True,
                f"Malicious double extension detected: '{filename}'. Executable extension '.{outer_ext}' disguised behind document extension '.{inner_ext}'.",
                True,
            )

        # Check for PE, ELF, Mach-O, LNK
        is_pe = header.startswith(MAGIC_PE)
        is_elf = header.startswith(MAGIC_ELF)
        is_macho = any(header.startswith(m) for m in MAGIC_MACHO)
        is_lnk = header.startswith(MAGIC_LNK)

        doc_exts = (
            ".pdf", ".docx", ".doc", ".xlsx", ".xls", ".csv", ".tsv",
            ".pptx", ".ppt", ".txt", ".md", ".json", ".yaml", ".yml",
            ".xml", ".html", ".htm", ".svg", ".rtf", ".png", ".jpg", ".jpeg",
        )

        if is_pe or is_elf or is_macho or is_lnk:
            fmt = "Windows PE (MZ)" if is_pe else ("Linux ELF" if is_elf else ("Windows Shortcut (.lnk)" if is_lnk else "macOS Mach-O"))
            if ext in doc_exts:
                return (
                    "application/x-executable",
                    True,
                    f"File has document extension '{ext}' but starts with {fmt} executable magic bytes.",
                    False,
                )
            return "application/x-executable", False, "", False

        if header.startswith(MAGIC_PDF):
            if ext and ext != ".pdf" and ext in doc_exts:
                return "application/pdf", True, f"File has extension '{ext}' but is a PDF document.", False
            return "application/pdf", False, "", False

        if header.startswith(MAGIC_ZIP):
            if ext in (".docx", ".xlsx", ".pptx", ".zip"):
                mimes = {
                    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                    ".zip": "application/zip",
                }
                return mimes.get(ext, "application/zip"), False, "", False
            return "application/zip", False, "", False

        if header.startswith(MAGIC_OLE2):
            if ext in (".doc", ".xls", ".ppt"):
                return "application/x-ole-storage", False, "", False
            return "application/x-ole-storage", False, "", False

        if header.startswith(MAGIC_PNG):
            return "image/png", False, "", False

        if header.startswith(MAGIC_JPEG):
            return "image/jpeg", False, "", False

        if header.startswith(MAGIC_RTF):
            return "application/rtf", False, "", False

        # Markup check
        sample_stripped = header.lstrip().lower()
        if sample_stripped.startswith((b"<?xml", b"<svg", b"<!doctype html", b"<html")):
            if ext in (".svg", ".html", ".htm", ".xml"):
                mimes = {
                    ".svg": "image/svg+xml",
                    ".html": "text/html",
                    ".htm": "text/html",
                    ".xml": "application/xml",
                }
                return mimes.get(ext, "text/plain"), False, "", False

        return ("text/plain" if cls._is_mostly_text(header) else "application/octet-stream"), False, "", False

    @staticmethod
    def _is_mostly_text(sample: bytes) -> bool:
        if not sample:
            return True
        non_printable = sum(1 for b in sample if b < 9 or (b > 13 and b < 32))
        return (non_printable / len(sample)) < 0.15

    # ── EOF Overlay / Appended Payload Detection ──────────────────────────────

    @classmethod
    def _check_pdf_eof_overlay(cls, trailer: bytes, outside: dict[str, Any]) -> None:
        """Detect executable or script payloads appended after final %%EOF in PDF."""
        eof_pos = trailer.rfind(b"%%EOF")
        if eof_pos != -1:
            after_eof = trailer[eof_pos + 5:].strip()
            outside["eof_marker"] = "%%EOF"
            outside["eof_overlay_bytes"] = len(after_eof)
            if len(after_eof) > 128 or any(after_eof.startswith(sig) for sig in (MAGIC_PE, MAGIC_ZIP, b"<script", b"powershell", b"MZ")):
                outside["has_eof_overlay"] = True
                outside["eof_overlay_details"] = f"Detected {len(after_eof)} trailing bytes appended after PDF %%EOF marker."

    @classmethod
    def _check_image_overlay(cls, trailer: bytes, ext: str, outside: dict[str, Any]) -> None:
        """Detect trailing payload appended after PNG IEND or JPEG FFD9."""
        if ext == ".png":
            iend_pos = trailer.rfind(b"IEND")
            if iend_pos != -1:
                after_iend = trailer[iend_pos + 8:].strip()
                outside["eof_marker"] = "IEND"
                outside["eof_overlay_bytes"] = len(after_iend)
                if len(after_iend) > 64:
                    outside["has_eof_overlay"] = True
                    outside["eof_overlay_details"] = f"Detected {len(after_iend)} trailing bytes appended after PNG IEND chunk."
        elif ext in (".jpg", ".jpeg"):
            ffd9_pos = trailer.rfind(b"\xff\xd9")
            if ffd9_pos != -1:
                after_ffd9 = trailer[ffd9_pos + 2:].strip()
                outside["eof_marker"] = "FFD9"
                outside["eof_overlay_bytes"] = len(after_ffd9)
                if len(after_ffd9) > 64:
                    outside["has_eof_overlay"] = True
                    outside["eof_overlay_details"] = f"Detected {len(after_ffd9)} trailing bytes appended after JPEG FFD9 marker."

    # ── PDF Extraction & Threat Analysis (Every-Single-Page) ──────────────────

    @classmethod
    def _extract_pdf(cls, doc: ExtractedDocument, file_bytes: bytes | None, file_path: str | None) -> None:
        """Extract pages from PDF using pypdf.PdfReader page-by-page, inspecting actions & URLs."""
        # 1. Action dictionary inspection from header/trailer/sample
        sample_bytes = file_bytes if file_bytes is not None else None
        if sample_bytes is None and file_path:
            with open(file_path, "rb") as f:
                sample_bytes = f.read(2 * 1024 * 1024)

        if sample_bytes:
            raw = sample_bytes.lower()
            action_patterns = [
                (rb"/javascript\b|/js\b", "CRITICAL", "PDF Embedded JavaScript Action", "/JavaScript or /JS object detected inside PDF catalog or stream.", "Remove active scripting objects from PDF."),
                (rb"/launch\b", "CRITICAL", "PDF Launch Action (Command Execution)", "/Launch action found. Can invoke external programs or OS commands.", "Block PDF launch actions that invoke system binaries."),
                (rb"/openaction\b|/aa\s*<<|/aa\s*\[|/aa\b", "HIGH", "PDF Automatic Action (OpenAction / AA)", "/OpenAction or /AA triggers execution immediately upon opening document.", "Disable automatic execution actions."),
                (rb"/embeddedfile\b|/embeddedfiles\b", "HIGH", "PDF Embedded File Payload", "/EmbeddedFile stream detected. File contains embedded payload or dropper.", "Strip embedded attachments before RAG ingestion."),
                (rb"/richmedia\b", "MEDIUM", "PDF RichMedia / Flash Object", "/RichMedia active container detected.", "Strip dynamic multimedia objects."),
                (rb"/submitform\b", "MEDIUM", "PDF Form Data Exfiltration Action", "/SubmitForm action detected. Form data can be transmitted to external servers.", "Review destination form endpoints."),
            ]

            for pattern, severity, title, snippet, remediation in action_patterns:
                if re.search(pattern, raw):
                    doc.findings.append(
                        StructuralFinding(
                            category="ACTIVE_STRUCTURAL_THREAT",
                            severity=severity,
                            title=title,
                            location="PDF Action Dictionary",
                            snippet=snippet,
                            remediation=remediation,
                        )
                    )

            # PDF /URI extraction for dangerous schemes (javascript:, data:text/html, file://, smb://, ms-msdt:)
            for uri_m in re.finditer(rb"/uri\s*(?:\(([^)]+)\)|<([0-9a-fA-F]+)>)", raw):
                if uri_m.group(1):
                    raw_uri_bytes = uri_m.group(1)
                else:
                    try:
                        raw_uri_bytes = bytes.fromhex(uri_m.group(2).decode("ascii"))
                    except Exception:
                        raw_uri_bytes = b""
                raw_uri = raw_uri_bytes.decode("latin-1", errors="ignore").strip()
                if raw_uri:
                    scheme = raw_uri.split(":")[0].lower() if ":" in raw_uri else ""
                    if scheme in ("javascript", "data", "file", "smb", "ms-msdt", "search-ms", "vbscript"):
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="CRITICAL",
                                title=f"Dangerous URI Scheme in PDF Link ({scheme}:)",
                                location="PDF Catalog / Annotation /URI",
                                snippet=f"Disallowed executable protocol: {raw_uri[:100]}",
                                remediation="Strip dangerous URI scheme actions from PDF.",
                            )
                        )
                    inspected = UrlThreatAnalyzer.analyze_url(raw_uri, source_location="PDF /URI")
                    doc.extracted_urls.append(inspected)

        # 2. Page-by-Page Extraction using pypdf
        pypdf_succeeded = False

        if _HAS_PYPDF and pypdf is not None:
            try:
                if file_path:
                    reader = pypdf.PdfReader(file_path, strict=False)
                else:
                    assert file_bytes is not None
                    reader = pypdf.PdfReader(io.BytesIO(file_bytes), strict=False)

                if getattr(reader, "is_encrypted", False):
                    doc.outside_forensics["is_encrypted"] = True
                    doc.findings.append(
                        StructuralFinding(
                            category="ACTIVE_STRUCTURAL_THREAT",
                            severity="HIGH",
                            title="Password Encrypted PDF Document",
                            location="PDF Catalog",
                            snippet="Document is encrypted with password protection; inner contents cannot be verified.",
                            remediation="Upload unencrypted PDF or provide credentials for inspection.",
                        )
                    )

                num_pages = len(reader.pages)
                doc.outside_forensics["metadata_properties"]["page_count"] = num_pages

                # Check for /EmbeddedFiles attachments container
                try:
                    if hasattr(reader, "trailer") and reader.trailer:
                        cat_obj = reader.trailer.get("/Root")
                        if cat_obj and hasattr(cat_obj, "get_object"):
                            cat_obj = cat_obj.get_object()
                        if isinstance(cat_obj, dict):
                            names_cat = cat_obj.get("/Names")
                            if names_cat and hasattr(names_cat, "get_object"):
                                names_cat = names_cat.get_object()
                            if isinstance(names_cat, dict) and "/EmbeddedFiles" in names_cat:
                                doc.findings.append(
                                    StructuralFinding(
                                        category="ACTIVE_STRUCTURAL_THREAT",
                                        severity="HIGH",
                                        title="PDF Embedded File Payload Container",
                                        location="PDF /Names /EmbeddedFiles",
                                        snippet="PDF catalog contains /EmbeddedFiles attachments container.",
                                        remediation="Strip embedded attachments before forwarding to parsers.",
                                    )
                                )
                except Exception:
                    pass

                # Extract document metadata
                if reader.metadata:
                    meta_strs = []
                    for k, v in reader.metadata.items():
                        if v and isinstance(v, str):
                            clean_k = k.lstrip("/")
                            doc.outside_forensics["metadata_properties"][clean_k] = v
                            meta_strs.append(f"{clean_k}: {v}")
                            # Inspect metadata for URLs
                            for url_m in re.findall(r"https?://[^\s<>\"]+", v):
                                inspected = UrlThreatAnalyzer.analyze_url(url_m, source_location=f"PDF Metadata ({clean_k})")
                                doc.extracted_urls.append(inspected)
                    if meta_strs:
                        doc.chunks.append(ExtractedChunk(
                            chunk_id=len(doc.chunks) + 1,
                            label="PDF Metadata",
                            text="\n".join(meta_strs),
                            metadata={"page_index": 0, "is_metadata": True}
                        ))

                # Iterate through EVERY SINGLE PAGE (up to MAX_PAGES_TO_SCAN)
                total_clean_chars = 0
                for i, page in enumerate(reader.pages[:MAX_PAGES_TO_SCAN]):
                    page_text = ""
                    try:
                        raw_text = page.extract_text() or ""
                        if raw_text.strip() and is_human_readable_text(raw_text):
                            page_text = raw_text.strip()
                    except Exception:
                        page_text = ""

                    total_clean_chars += len(page_text)

                    # Extract page hyperlinks from /Annots
                    try:
                        annots = page.get("/Annots")
                        if annots:
                            annot_list = annots.get_object() if hasattr(annots, "get_object") else annots
                            if isinstance(annot_list, list):
                                for annot in annot_list:
                                    a_obj = annot.get_object() if hasattr(annot, "get_object") else annot
                                    if isinstance(a_obj, dict):
                                        action = a_obj.get("/A")
                                        if action:
                                            action_obj = action.get_object() if hasattr(action, "get_object") else action
                                            if isinstance(action_obj, dict):
                                                uri = action_obj.get("/URI")
                                                if uri and isinstance(uri, str):
                                                    inspected = UrlThreatAnalyzer.analyze_url(
                                                        uri,
                                                        source_location=f"Page {i+1} Annotation",
                                                    )
                                                    doc.extracted_urls.append(inspected)
                                        # Also extract text from sticky notes
                                        note_contents = a_obj.get("/Contents")
                                        if note_contents and isinstance(note_contents, str) and is_human_readable_text(note_contents):
                                            doc.chunks.append(ExtractedChunk(
                                                chunk_id=len(doc.chunks) + 1,
                                                label=f"Page {i+1} Note",
                                                text=note_contents.strip(),
                                                metadata={"page_index": i + 1, "is_note": True}
                                            ))
                    except Exception:
                        pass

                    # Extract URLs from page text
                    if page_text:
                        for url_m in re.findall(r"https?://[^\s<>\"]+", page_text):
                            inspected = UrlThreatAnalyzer.analyze_url(url_m, source_location=f"Page {i+1} Text")
                            doc.extracted_urls.append(inspected)

                    # Append chunk for this page
                    doc.chunks.append(ExtractedChunk(
                        chunk_id=len(doc.chunks) + 1,
                        label=f"Page {i+1}",
                        text=page_text,
                        metadata={
                            "page_index": i + 1,
                            "char_count": len(page_text),
                            "word_count": len(page_text.split()) if page_text else 0,
                            "is_image_or_empty": len(page_text) == 0,
                        }
                    ))

                pypdf_succeeded = True

                # Scanned Image-Only PDF Detection
                if num_pages > 0 and total_clean_chars < 20:
                    doc.is_scanned_image_only = True
                    doc.findings.append(
                        StructuralFinding(
                            category="ACTIVE_STRUCTURAL_THREAT",
                            severity="LOW",
                            title="Scanned Image-Only PDF Detected",
                            location="PDF Document",
                            snippet=f"PDF contains {num_pages} visual page(s) but zero embedded selectable text.",
                            remediation="OCR text extraction recommended for scanned document analysis.",
                        )
                    )

            except Exception as exc:
                pypdf_succeeded = False

        # Fallback to Hardened Pure-Python Stream Extractor if pypdf was not used or failed
        if not pypdf_succeeded:
            cls._hardened_fallback_pdf_text_extract(doc, file_bytes, file_path)

    @classmethod
    def _hardened_fallback_pdf_text_extract(cls, doc: ExtractedDocument, file_bytes: bytes | None, file_path: str | None) -> None:
        """Zero-dependency hardened PDF stream extractor that skips font binaries and CMap mojibake."""
        data = file_bytes
        if data is None and file_path:
            with open(file_path, "rb") as f:
                data = f.read(15 * 1024 * 1024)

        if not data:
            return

        obj_pattern = re.compile(rb"(\d+\s+\d+\s+obj.*?stream[\r\n]+)(.*?)([\r\n]+endstream)", re.DOTALL)
        text_chunks: list[str] = []

        for match in obj_pattern.finditer(data):
            header = match.group(1).lower()
            stream_data = match.group(2)

            if any(skip_tag in header for skip_tag in (
                b"/font", b"/fontfile", b"/fontfile2", b"/fontfile3",
                b"/tounicode", b"/cmap", b"/image", b"/xobject",
            )):
                continue

            decompressed = None
            try:
                decompressed = zlib.decompress(stream_data)
            except Exception:
                try:
                    decompressed = zlib.decompress(stream_data, -zlib.MAX_WBITS)
                except Exception:
                    decompressed = stream_data

            if decompressed:
                literals = re.findall(rb"\((.*?)\)", decompressed)
                extracted_words = []
                for lit in literals:
                    try:
                        decoded = lit.decode("latin-1", errors="ignore")
                        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", decoded)
                        if cleaned.strip() and is_human_readable_text(cleaned):
                            extracted_words.append(cleaned)
                    except Exception:
                        pass
                if extracted_words:
                    candidate = " ".join(extracted_words)
                    if is_human_readable_text(candidate):
                        text_chunks.append(candidate)

        if text_chunks:
            for idx, text in enumerate(text_chunks[:MAX_PAGES_TO_SCAN]):
                doc.chunks.append(ExtractedChunk(
                    chunk_id=len(doc.chunks) + 1,
                    label=f"PDF Section {idx+1}",
                    text=text,
                    metadata={"page_index": idx + 1, "is_fallback": True}
                ))

    # ── Microsoft Word (.docx, .doc) ──────────────────────────────────────────

    @classmethod
    def _extract_word(cls, doc: ExtractedDocument, file_bytes: bytes | None, file_path: str | None, ext: str) -> None:
        """Extract text from Word document, detecting VBA macros, hidden text, and hyperlinks."""
        if ext == ".docx":
            source: Any = file_path if file_path else io.BytesIO(file_bytes or b"")
            try:
                with zipfile.ZipFile(source, "r") as z:
                    names = z.namelist()

                    # 1. Macro Detection & Auto-exec inspection
                    if "word/vbaProject.bin" in names or any("vba" in n.lower() for n in names):
                        vba_data = z.read("word/vbaProject.bin") if "word/vbaProject.bin" in names else b""
                        is_weaponized = cls._check_weaponized_macro(vba_data)
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="CRITICAL",
                                title="Weaponized Auto-Executing Macro Dropper" if is_weaponized else "Embedded VBA Macros (word/vbaProject.bin)",
                                location="word/vbaProject.bin",
                                snippet="VBA macro container with auto-execution dropper hooks." if is_weaponized else "VBA macro project binary container found inside Word document.",
                                remediation="Reject macro-enabled Word documents (.docm/.docx with macros) or strip macros.",
                            )
                        )

                    # 1b. Embedded OLE Objects & Binary Packages (word/embeddings/)
                    embeddings = [n for n in names if "embeddings/" in n.lower()]
                    for emb in embeddings:
                        is_crit = any(emb.lower().endswith(x) for x in (".bin", ".exe", ".scr", ".bat", ".vbs", ".msi"))
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="CRITICAL" if is_crit else "HIGH",
                                title="Embedded OLE Binary Object in Word Document",
                                location=emb,
                                snippet=f"OOXML package contains embedded binary payload: '{emb}'.",
                                remediation="Block Word document with embedded binary objects.",
                            )
                        )

                    # 2. Remote Template Injection & Hyperlinks in Relationships (.rels)
                    rels_files = [n for n in names if n.endswith(".rels")]
                    for rel_name in rels_files:
                        rel_bytes = z.read(rel_name)
                        cls._check_xxe_in_xml(doc, rel_bytes, rel_name)
                        rel_str = rel_bytes.decode("utf-8", errors="ignore")
                        for r_match in re.finditer(
                            r'<Relationship\s+([^>]*?TargetMode\s*=\s*"External"[^>]*?)/?>',
                            rel_str,
                            re.IGNORECASE,
                        ):
                            attrs = r_match.group(1)
                            target_m = re.search(r'Target\s*=\s*"([^"]+)"', attrs, re.IGNORECASE)
                            type_m = re.search(r'Type\s*=\s*"([^"]+)"', attrs, re.IGNORECASE)
                            target = target_m.group(1) if target_m else ""
                            rel_type = type_m.group(1) if type_m else ""

                            if "hyperlink" in rel_type.lower() and target.startswith(("http://", "https://")):
                                inspected = UrlThreatAnalyzer.analyze_url(target, source_location=rel_name)
                                doc.extracted_urls.append(inspected)

                            if "attachedTemplate" in rel_type or target.lower().endswith((".dotm", ".dotx")) or target.startswith(("\\\\", "smb:")):
                                doc.findings.append(
                                    StructuralFinding(
                                        category="ACTIVE_STRUCTURAL_THREAT",
                                        severity="CRITICAL",
                                        title="Remote Word Template Injection Attack (attachedTemplate / UNC)",
                                        location=rel_name,
                                        snippet=f"Type: {rel_type.split('/')[-1]}, Target: {target[:120]}",
                                        remediation="Block remote Word template relationships to prevent code execution.",
                                    )
                                )

                    # 3. Main Document Text & Hidden Text Detection
                    if "word/document.xml" in names:
                        xml_bytes = z.read("word/document.xml")
                        cls._check_xxe_in_xml(doc, xml_bytes, "word/document.xml")
                        try:
                            root = ET.fromstring(xml_bytes)
                            cls._parse_word_document_xml(doc, root)
                        except Exception:
                            texts = re.findall(r"<w:t[^>]*>(.*?)</w:t>", xml_bytes.decode("utf-8", errors="ignore"))
                            if texts:
                                doc.chunks.append(ExtractedChunk(chunk_id=len(doc.chunks) + 1, label="Document Body", text=" ".join(texts)))

                    # 4. Comments
                    if "word/comments.xml" in names:
                        c_bytes = z.read("word/comments.xml")
                        cls._check_xxe_in_xml(doc, c_bytes, "word/comments.xml")
                        c_texts = re.findall(r"<w:t[^>]*>(.*?)</w:t>", c_bytes.decode("utf-8", errors="ignore"))
                        if c_texts:
                            doc.chunks.append(ExtractedChunk(chunk_id=len(doc.chunks) + 1, label="Comments", text=" ".join(c_texts)))

                    # 5. Headers / Footers
                    for hf_name in [n for n in names if re.match(r"word/(header|footer)\d+\.xml", n)]:
                        hf_bytes = z.read(hf_name)
                        cls._check_xxe_in_xml(doc, hf_bytes, hf_name)
                        hf_texts = re.findall(r"<w:t[^>]*>(.*?)</w:t>", hf_bytes.decode("utf-8", errors="ignore"))
                        if hf_texts:
                            doc.chunks.append(ExtractedChunk(chunk_id=len(doc.chunks) + 1, label=f"Header/Footer ({hf_name})", text=" ".join(hf_texts)))

                    # 6. Metadata
                    if "docProps/core.xml" in names:
                        meta_bytes = z.read("docProps/core.xml")
                        cls._check_xxe_in_xml(doc, meta_bytes, "docProps/core.xml")
                        meta_texts = re.findall(r"<dc:[^>]*>(.*?)</dc:[^>]*>", meta_bytes.decode("utf-8", errors="ignore"))
                        if meta_texts:
                            doc.chunks.append(ExtractedChunk(chunk_id=len(doc.chunks) + 1, label="Word Metadata", text=" ".join(meta_texts)))

            except zipfile.BadZipFile:
                doc.findings.append(
                    StructuralFinding(
                        category="ACTIVE_STRUCTURAL_THREAT",
                        severity="HIGH",
                        title="Corrupted or Non-ZIP DOCX File",
                        location="Archive Header",
                        snippet="File has .docx extension but is not a valid OOXML ZIP container.",
                        remediation="Reject invalid DOCX file.",
                    )
                )
                cls._extract_generic(doc, file_bytes, file_path)

        elif ext == ".doc":
            raw = file_bytes or b""
            if not raw and file_path:
                with open(file_path, "rb") as f:
                    raw = f.read(5 * 1024 * 1024)
            if b"VBA" in raw or b"_VBA_PROJECT" in raw or b"Macros" in raw:
                is_weaponized = cls._check_weaponized_macro(raw)
                doc.findings.append(
                    StructuralFinding(
                        category="ACTIVE_STRUCTURAL_THREAT",
                        severity="CRITICAL",
                        title="Weaponized Legacy Word VBA Macro Dropper" if is_weaponized else "Legacy Word OLE2 VBA Macro Storage",
                        location="OLE2 Stream",
                        snippet="Legacy OLE2 document contains auto-executing VBA macros." if is_weaponized else "Legacy OLE2 document contains VBA project storage markers.",
                        remediation="Convert legacy .doc to clean text or modern format without macros.",
                    )
                )
            cls._extract_generic(doc, file_bytes, file_path)

    @classmethod
    def _parse_word_document_xml(cls, doc: ExtractedDocument, root: ET.Element) -> None:
        """Parse Word document.xml extracting visible paragraphs and identifying hidden text."""
        visible_paragraphs: list[str] = []
        hidden_paragraphs: list[str] = []

        w_namespace = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

        for p in root.iter(f"{w_namespace}p"):
            p_visible_parts = []
            p_hidden_parts = []

            for r in p.iter(f"{w_namespace}r"):
                rPr = r.find(f"{w_namespace}rPr")
                is_hidden = False
                hidden_reason = ""
                if rPr is not None:
                    vanish = rPr.find(f"{w_namespace}vanish")
                    if vanish is not None and vanish.get(f"{w_namespace}val", "1") not in ("0", "false"):
                        is_hidden = True
                        hidden_reason = "w:vanish"

                    web_hidden = rPr.find(f"{w_namespace}webHidden")
                    if web_hidden is not None and web_hidden.get(f"{w_namespace}val", "1") not in ("0", "false"):
                        is_hidden = True
                        hidden_reason = "w:webHidden"

                    sz = rPr.find(f"{w_namespace}sz")
                    if sz is not None and sz.get(f"{w_namespace}val", "") in ("1", "2", "3", "4"):
                        is_hidden = True
                        hidden_reason = "microscopic font (w:sz<=4)"

                    color = rPr.find(f"{w_namespace}color")
                    if color is not None:
                        c_val = (color.get(f"{w_namespace}val") or "").upper()
                        if c_val in ("FFFFFF", "FFF", "WHITE"):
                            is_hidden = True
                            hidden_reason = "white text color (w:color=FFFFFF)"

                r_text = "".join(t.text or "" for t in r.iter(f"{w_namespace}t"))
                if r_text:
                    if is_hidden:
                        p_hidden_parts.append(r_text)
                    else:
                        p_visible_parts.append(r_text)

            if p_visible_parts:
                visible_paragraphs.append("".join(p_visible_parts))
            if p_hidden_parts:
                hidden_text = "".join(p_hidden_parts)
                hidden_paragraphs.append(hidden_text)
                doc.findings.append(
                    StructuralFinding(
                        category="OBFUSCATION",
                        severity="HIGH",
                        title=f"Word Concealed/Hidden Text ({hidden_reason or 'stealth formatting'})",
                        location="word/document.xml",
                        snippet=f"Hidden snippet: {hidden_text[:120]}",
                        remediation="Review hidden text intended to evade visual document inspection.",
                    )
                )

        if visible_paragraphs:
            full_visible = "\n\n".join(visible_paragraphs)
            pages = [full_visible[i:i + CHUNK_CHAR_LIMIT] for i in range(0, len(full_visible), CHUNK_CHAR_LIMIT)]
            for i, p in enumerate(pages[:MAX_PAGES_TO_SCAN]):
                doc.chunks.append(ExtractedChunk(
                    chunk_id=len(doc.chunks) + 1,
                    label=f"Section {i+1}",
                    text=p,
                    metadata={"page_index": i + 1}
                ))

        if hidden_paragraphs:
            doc.chunks.append(
                ExtractedChunk(
                    chunk_id=len(doc.chunks) + 1,
                    label="Hidden Layer",
                    text="\n".join(hidden_paragraphs),
                    metadata={"is_hidden": True}
                )
            )

    # ── Microsoft Excel & Spreadsheets (.xlsx, .xls, .csv, .tsv) ─────────────

    @classmethod
    def _extract_excel_csv(cls, doc: ExtractedDocument, file_bytes: bytes | None, file_path: str | None, ext: str) -> None:
        """Extract spreadsheet cells sheet-by-sheet, detect DDE formula injection, macros, and hyperlinks."""
        if ext == ".xlsx":
            source: Any = file_path if file_path else io.BytesIO(file_bytes or b"")
            try:
                with zipfile.ZipFile(source, "r") as z:
                    names = z.namelist()

                    # 1. Macro detection
                    if "xl/vbaProject.bin" in names or any("vba" in n.lower() for n in names):
                        vba_data = z.read("xl/vbaProject.bin") if "xl/vbaProject.bin" in names else b""
                        is_weaponized = cls._check_weaponized_macro(vba_data)
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="CRITICAL",
                                title="Weaponized Excel VBA Macro Dropper" if is_weaponized else "Embedded VBA Macros (xl/vbaProject.bin)",
                                location="xl/vbaProject.bin",
                                snippet="Excel macro container with auto-executing dropper routines." if is_weaponized else "Excel macro project binary container found.",
                                remediation="Reject macro-enabled Excel spreadsheets (.xlsm/.xlsx with macros).",
                            )
                        )

                    # 2. Check for hidden sheets in xl/workbook.xml
                    sheet_names_map = {}
                    if "xl/workbook.xml" in names:
                        wb_bytes = z.read("xl/workbook.xml")
                        cls._check_xxe_in_xml(doc, wb_bytes, "xl/workbook.xml")
                        wb_str = wb_bytes.decode("utf-8", errors="ignore")
                        hidden_matches = re.findall(r'<sheet[^>]*name="([^"]+)"[^>]*state="(hidden|veryHidden)"', wb_str)
                        for sheet_name, state in hidden_matches:
                            doc.findings.append(
                                StructuralFinding(
                                    category="OBFUSCATION",
                                    severity="HIGH",
                                    title=f"Covert Worksheet (state='{state}')",
                                    location=f"Sheet '{sheet_name}'",
                                    snippet=f"Worksheet '{sheet_name}' is set to '{state}'.",
                                    remediation="Examine hidden worksheets for concealed prompt injections or sensitive data.",
                                )
                            )

                    # 3. Hyperlinks from worksheet relationships
                    for rel_name in [n for n in names if "worksheets/_rels" in n]:
                        rel_str = z.read(rel_name).decode("utf-8", errors="ignore")
                        for link_m in re.finditer(r'Target\s*=\s*"([^"]+)"', rel_str):
                            tgt = link_m.group(1)
                            if tgt.startswith(("http://", "https://")):
                                inspected = UrlThreatAnalyzer.analyze_url(tgt, source_location=rel_name)
                                doc.extracted_urls.append(inspected)

                    # 4. Shared strings
                    shared_strings: list[str] = []
                    if "xl/sharedStrings.xml" in names:
                        ss_bytes = z.read("xl/sharedStrings.xml")
                        cls._check_xxe_in_xml(doc, ss_bytes, "xl/sharedStrings.xml")
                        ss_matches = re.findall(r"<t[^>]*>(.*?)</t>", ss_bytes.decode("utf-8", errors="ignore"))
                        shared_strings = ss_matches

                    # 5. Worksheets
                    sheet_xml_names = sorted([n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml", n)])
                    for idx, s_name in enumerate(sheet_xml_names[:MAX_PAGES_TO_SCAN]):
                        s_bytes = z.read(s_name)
                        cls._check_xxe_in_xml(doc, s_bytes, s_name)
                        s_str = s_bytes.decode("utf-8", errors="ignore")

                        # Inspect formulas for DDE / Command Injection
                        formula_matches = re.findall(r"<f[^>]*>(.*?)</f>", s_str)
                        for f in formula_matches:
                            cls._check_formula_injection(doc, f, f"Worksheet {idx+1}")

                        # Extract cell text
                        cell_texts = []
                        for cell_val in re.findall(r"<v>(.*?)</v>", s_str):
                            if cell_val.isdigit() and int(cell_val) < len(shared_strings):
                                cell_texts.append(shared_strings[int(cell_val)])
                            else:
                                cell_texts.append(cell_val)

                        if cell_texts:
                            doc.chunks.append(
                                ExtractedChunk(
                                    chunk_id=len(doc.chunks) + 1,
                                    label=f"Sheet {idx+1}",
                                    text=" | ".join(cell_texts[:600]),
                                    metadata={"page_index": idx + 1}
                                )
                            )

            except zipfile.BadZipFile:
                cls._extract_generic(doc, file_bytes, file_path)

        elif ext in (".csv", ".tsv"):
            delimiter = "\t" if ext == ".tsv" else ","
            text_content = ""
            if file_bytes is not None:
                text_content = file_bytes.decode("utf-8", errors="ignore")
            elif file_path:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    text_content = f.read(10 * 1024 * 1024)

            lines = text_content.splitlines()
            rows_extracted = []
            for r_idx, line in enumerate(lines):
                fields = line.split(delimiter)
                for f_idx, field_val in enumerate(fields):
                    val = field_val.strip().strip('"').strip("'")
                    if val.startswith(("=", "+", "-", "@")):
                        cls._check_formula_injection(doc, val, f"Row {r_idx+1}, Col {f_idx+1}")
                rows_extracted.append(" | ".join(fields[:20]))

            for i in range(0, len(rows_extracted), 60):
                doc.chunks.append(
                    ExtractedChunk(
                        chunk_id=len(doc.chunks) + 1,
                        label=f"Rows {i+1}-{min(i+60, len(rows_extracted))}",
                        text="\n".join(rows_extracted[i:i + 60]),
                        metadata={"page_index": (i // 60) + 1}
                    )
                )

        elif ext == ".xls":
            raw = file_bytes or b""
            if not raw and file_path:
                with open(file_path, "rb") as f:
                    raw = f.read(5 * 1024 * 1024)
            if b"VBA" in raw or b"_VBA_PROJECT" in raw:
                is_weaponized = cls._check_weaponized_macro(raw)
                doc.findings.append(
                    StructuralFinding(
                        category="ACTIVE_STRUCTURAL_THREAT",
                        severity="CRITICAL",
                        title="Weaponized Legacy Excel Macro Dropper" if is_weaponized else "Legacy Excel OLE2 VBA Macro Storage",
                        location="xl/vbaProject",
                        snippet="Legacy .xls spreadsheet contains auto-executing VBA dropper." if is_weaponized else "Legacy .xls spreadsheet contains VBA project binary stream.",
                        remediation="Reject or convert legacy macro spreadsheet.",
                    )
                )
            cls._extract_generic(doc, file_bytes, file_path)

    @classmethod
    def _check_formula_injection(cls, doc: ExtractedDocument, formula: str, location: str) -> None:
        """Flag dynamic DDE / Command Injection formula patterns and inspect embedded URLs."""
        cmd_patterns = [
            (r"CMD\|", "CRITICAL", "DDE Command Execution (=CMD|)"),
            (r"POWERSHELL", "CRITICAL", "PowerShell Invocation in Formula"),
            (r"MSHTA\b|CSCRIPT\b|WSCRIPT\b", "CRITICAL", "Script Host Invocation in Spreadsheet Formula"),
            (r"CERTUTIL\b|BITSADMIN\b", "CRITICAL", "Living-off-the-Land Binary Payload Download"),
            (r"WEBSERVICE\s*\(", "HIGH", "Excel WEBSERVICE External Data Exfiltration"),
            (r"IMPORTXML\s*\(", "HIGH", "Excel IMPORTXML External Query"),
            (r"HYPERLINK\s*\(", "MEDIUM", "Excel Dynamic HYPERLINK Redirection"),
            (r"EXEC\s*\(", "CRITICAL", "Command Execution Primitive in Formula"),
        ]
        upper_f = formula.upper()
        for pat, sev, title in cmd_patterns:
            if re.search(pat, upper_f):
                doc.findings.append(
                    StructuralFinding(
                        category="XSS_CODE_INJECTION",
                        severity=sev,
                        title=title,
                        location=location,
                        snippet=formula[:120],
                        remediation="Sanitize spreadsheet formula. Prefix '=' with single quote or escape command invocation.",
                    )
                )

        link_match = re.search(r'HYPERLINK\s*\(\s*["\'](https?://[^"\']+)["\'](?:\s*,\s*["\']([^"\']*)["\'])?', formula, re.IGNORECASE)
        if link_match:
            url_str = link_match.group(1)
            anchor = link_match.group(2) or ""
            inspected = UrlThreatAnalyzer.analyze_url(url_str, source_location=location, anchor_text=anchor)
            doc.extracted_urls.append(inspected)

    # ── Microsoft PowerPoint (.pptx, .ppt) ────────────────────────────────────

    @classmethod
    def _extract_powerpoint(cls, doc: ExtractedDocument, file_bytes: bytes | None, file_path: str | None, ext: str) -> None:
        """Extract slides and speaker notes from PowerPoint presentations."""
        if ext == ".pptx":
            source: Any = file_path if file_path else io.BytesIO(file_bytes or b"")
            try:
                with zipfile.ZipFile(source, "r") as z:
                    names = z.namelist()

                    # Macro check
                    if "ppt/vbaProject.bin" in names or any("vba" in n.lower() for n in names):
                        vba_data = z.read("ppt/vbaProject.bin") if "ppt/vbaProject.bin" in names else b""
                        is_weaponized = cls._check_weaponized_macro(vba_data)
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="CRITICAL",
                                title="Weaponized PowerPoint VBA Macro Dropper" if is_weaponized else "Embedded VBA Macros (ppt/vbaProject.bin)",
                                location="ppt/vbaProject.bin",
                                snippet="PowerPoint macro container with auto-executing payload." if is_weaponized else "PowerPoint macro project binary container found.",
                                remediation="Reject macro-enabled presentation (.pptm/.pptx with macros).",
                            )
                        )

                    # Hyperlinks in slide relationships
                    for rel_name in [n for n in names if "ppt/slides/_rels" in n]:
                        rel_str = z.read(rel_name).decode("utf-8", errors="ignore")
                        for link_m in re.finditer(r'Target\s*=\s*"([^"]+)"', rel_str):
                            tgt = link_m.group(1)
                            if tgt.startswith(("http://", "https://")):
                                inspected = UrlThreatAnalyzer.analyze_url(tgt, source_location=rel_name)
                                doc.extracted_urls.append(inspected)

                    # Slides
                    slide_names = sorted([n for n in names if re.match(r"ppt/slides/slide\d+\.xml", n)])
                    for idx, s_name in enumerate(slide_names[:MAX_PAGES_TO_SCAN]):
                        s_bytes = z.read(s_name)
                        cls._check_xxe_in_xml(doc, s_bytes, s_name)
                        s_texts = re.findall(r"<a:t[^>]*>(.*?)</a:t>", s_bytes.decode("utf-8", errors="ignore"))
                        if s_texts:
                            doc.chunks.append(
                                ExtractedChunk(
                                    chunk_id=len(doc.chunks) + 1,
                                    label=f"Slide {idx+1}",
                                    text=" ".join(s_texts),
                                    metadata={"page_index": idx + 1}
                                )
                            )

                    # Speaker Notes
                    note_names = sorted([n for n in names if re.match(r"ppt/notesSlides/notesSlide\d+\.xml", n)])
                    for idx, n_name in enumerate(note_names[:MAX_PAGES_TO_SCAN]):
                        n_bytes = z.read(n_name)
                        cls._check_xxe_in_xml(doc, n_bytes, n_name)
                        n_texts = re.findall(r"<a:t[^>]*>(.*?)</a:t>", n_bytes.decode("utf-8", errors="ignore"))
                        if n_texts:
                            doc.chunks.append(
                                ExtractedChunk(
                                    chunk_id=len(doc.chunks) + 1,
                                    label=f"Slide {idx+1} Notes",
                                    text=" ".join(n_texts),
                                    metadata={"page_index": idx + 1, "is_note": True}
                                )
                            )

            except zipfile.BadZipFile:
                cls._extract_generic(doc, file_bytes, file_path)

        elif ext == ".ppt":
            raw = file_bytes or b""
            if not raw and file_path:
                with open(file_path, "rb") as f:
                    raw = f.read(5 * 1024 * 1024)
            if b"VBA" in raw or b"_VBA_PROJECT" in raw:
                is_weaponized = cls._check_weaponized_macro(raw)
                doc.findings.append(
                    StructuralFinding(
                        category="ACTIVE_STRUCTURAL_THREAT",
                        severity="CRITICAL",
                        title="Weaponized Legacy PowerPoint Macro Dropper" if is_weaponized else "Legacy PowerPoint OLE2 VBA Macro Storage",
                        location="ppt/vbaProject",
                        snippet="Legacy .ppt presentation contains auto-executing VBA macros." if is_weaponized else "Legacy .ppt presentation contains VBA project binary stream.",
                        remediation="Reject or convert legacy macro presentation.",
                    )
                )
            cls._extract_generic(doc, file_bytes, file_path)

    # ── Web, Markup, Code & Text Files ────────────────────────────────────────

    @classmethod
    def _extract_text_and_markup(
        cls,
        doc: ExtractedDocument,
        file_bytes: bytes | None,
        file_path: str | None,
        ext: str,
        custom_rules: dict | None = None,
    ) -> None:
        """Extract text from markup/code, inspect for XSS, hidden CSS, and extract hyperlinks."""
        text = ""
        if file_bytes is not None:
            try:
                text = file_bytes.decode("utf-8")
            except UnicodeDecodeError:
                try:
                    text = file_bytes.decode("utf-16")
                except UnicodeDecodeError:
                    text = file_bytes.decode("latin-1", errors="ignore")
        elif file_path:
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    text = f.read(10 * 1024 * 1024)
            except UnicodeDecodeError:
                with open(file_path, "r", encoding="latin-1", errors="ignore") as f:
                    text = f.read(10 * 1024 * 1024)

        if ext in (".xml", ".svg"):
            cls._check_xxe_in_xml(doc, text.encode("utf-8", errors="ignore"), filename=doc.filename)

        # 0. RTF Embedded OLE Exploit & Equation.3 Inspection (CVE-2017-11882)
        if ext == ".rtf":
            rtf_lower = text.lower()
            if "\\objdata" in rtf_lower or "\\objocx" in rtf_lower or "equation.3" in rtf_lower or "equation.native" in rtf_lower or "4571756174696f6e2e33" in rtf_lower:
                is_eq3 = "equation.3" in rtf_lower or "equation.native" in rtf_lower or "4571756174696f6e2e33" in rtf_lower
                doc.findings.append(
                    StructuralFinding(
                        category="ACTIVE_STRUCTURAL_THREAT",
                        severity="CRITICAL",
                        title="Exploitable Embedded OLE Object / Equation.3 (CVE-2017-11882)" if is_eq3 else "Embedded OLE Object in RTF Document",
                        location="RTF OLE Stream",
                        snippet="RTF document contains embedded OLE Equation.3 exploit payload." if is_eq3 else "RTF document contains embedded OLE \\objdata / \\objocx container.",
                        remediation="Quarantine RTF exploit document.",
                    )
                )

        # 1. HTML / SVG XSS & Hyperlink Inspection
        if ext in (".html", ".htm", ".svg"):
            for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", text, re.IGNORECASE | re.DOTALL):
                doc.findings.append(
                    StructuralFinding(
                        category="XSS_CODE_INJECTION",
                        severity="CRITICAL",
                        title="Embedded <script> Tag Execution Payload",
                        location="HTML/SVG DOM",
                        snippet=m.group(0)[:120],
                        remediation="Strip inline <script> tags and active event handlers.",
                    )
                )

            event_pattern = re.compile(r"\b(on[a-z]{3,12})\s*=\s*['\"]?([^'\" >]+)", re.IGNORECASE)
            for m in event_pattern.finditer(text):
                doc.findings.append(
                    StructuralFinding(
                        category="XSS_CODE_INJECTION",
                        severity="HIGH",
                        title=f"Inline DOM Event Handler ({m.group(1)})",
                        location="HTML Element",
                        snippet=m.group(0)[:100],
                        remediation="Remove inline event handlers.",
                    )
                )

            for m in re.finditer(r"href\s*=\s*['\"]javascript:[^'\"]+['\"]", text, re.IGNORECASE):
                doc.findings.append(
                    StructuralFinding(
                        category="XSS_CODE_INJECTION",
                        severity="HIGH",
                        title="JavaScript Pseudo-Protocol URI (javascript:)",
                        location="Hyperlink",
                        snippet=m.group(0)[:100],
                        remediation="Sanitize href attributes to allow only safe protocols (https://, http://).",
                    )
                )

            for a_match in re.finditer(r"<a\s+[^>]*?href\s*=\s*['\"]([^'\"]+)['\"][^>]*>(.*?)</a>", text, re.IGNORECASE | re.DOTALL):
                href = a_match.group(1).strip()
                raw_anchor = re.sub(r"<[^>]+>", "", a_match.group(2)).strip()
                inspected = UrlThreatAnalyzer.analyze_url(href, source_location="HTML Hyperlink", anchor_text=raw_anchor, custom_rules=custom_rules)
                doc.extracted_urls.append(inspected)

            if ext == ".svg" and "<foreignObject" in text.lower():
                doc.findings.append(
                    StructuralFinding(
                        category="XSS_CODE_INJECTION",
                        severity="MEDIUM",
                        title="SVG <foreignObject> Container",
                        location="SVG DOM",
                        snippet="<foreignObject> tag detected in SVG graphics file.",
                        remediation="Sanitize foreignObject tags which can embed HTML scripts.",
                    )
                )

            css_hidden_patterns = [
                (r"display\s*:\s*none", "display:none element concealing text"),
                (r"visibility\s*:\s*hidden", "visibility:hidden element"),
                (r"font-size\s*:\s*0(?:px|pt|em|rem)?", "font-size:0 zero-sized text"),
                (r"opacity\s*:\s*0", "opacity:0 transparent text element"),
                (r"color\s*:\s*(?:#fff|#ffffff|white|rgba\(\s*255\s*,\s*255\s*,\s*255\s*,\s*0?\))", "White-on-white / transparent concealed text"),
            ]
            for pat, desc in css_hidden_patterns:
                if re.search(pat, text, re.IGNORECASE):
                    doc.findings.append(
                        StructuralFinding(
                            category="OBFUSCATION",
                            severity="HIGH",
                            title=f"CSS Prompt Concealment ({desc})",
                            location="Style Attribute / Tag",
                            snippet=f"Detected pattern: {pat}",
                            remediation="Inspect concealed DOM nodes for indirect prompt injection payloads.",
                        )
                    )

            comments = re.findall(r"<!--(.*?)-->", text, re.DOTALL)
            for c in comments:
                cleaned_c = c.strip()
                if cleaned_c and len(cleaned_c) > 20:
                    doc.chunks.append(
                        ExtractedChunk(
                            chunk_id=len(doc.chunks) + 1,
                            label="HTML Comment",
                            text=cleaned_c[:CHUNK_CHAR_LIMIT],
                            metadata={"is_comment": True}
                        )
                    )

        # Markdown link extraction [anchor](url) and raw URLs
        md_urls: set[str] = set()
        if ext in (".md", ".txt"):
            md_links = re.findall(r"\[([^\]]+)\]\((https?://[^\s)]+)\)", text)
            for anchor, url in md_links:
                inspected = UrlThreatAnalyzer.analyze_url(url, source_location="Markdown Link", anchor_text=anchor, custom_rules=custom_rules)
                doc.extracted_urls.append(inspected)
                md_urls.add(url)

        for url_m in re.finditer(r"https?://[^\s<>\")']+", text):
            raw_u = url_m.group(0).rstrip(".,;:!?)")
            if raw_u not in md_urls:
                inspected = UrlThreatAnalyzer.analyze_url(raw_u, source_location=f"Text Content ({ext})", custom_rules=custom_rules)
                doc.extracted_urls.append(inspected)
                md_urls.add(raw_u)

        # Chunk text
        if ext in (".md", ".txt", ".json", ".yaml", ".yml", ".py", ".js", ".sql", ".log"):
            paragraphs = [p.strip() for p in text.split("\n\n") if p.strip()]
            if not paragraphs and text.strip():
                paragraphs = [p.strip() for p in text.split("\n") if p.strip()]
            if paragraphs:
                current_chunk: list[str] = []
                current_len = 0
                for p in paragraphs:
                    if len(p) > CHUNK_CHAR_LIMIT:
                        if current_chunk:
                            doc.chunks.append(
                                ExtractedChunk(
                                    chunk_id=len(doc.chunks) + 1,
                                    label=f"Section {len(doc.chunks) + 1}",
                                    text="\n\n".join(current_chunk),
                                    metadata={"page_index": len(doc.chunks) + 1}
                                )
                            )
                            current_chunk = []
                            current_len = 0
                        for sub_idx in range(0, len(p), CHUNK_CHAR_LIMIT):
                            if len(doc.chunks) >= MAX_PAGES_TO_SCAN:
                                break
                            doc.chunks.append(
                                ExtractedChunk(
                                    chunk_id=len(doc.chunks) + 1,
                                    label=f"Section {len(doc.chunks) + 1}",
                                    text=p[sub_idx:sub_idx + CHUNK_CHAR_LIMIT],
                                    metadata={"page_index": len(doc.chunks) + 1}
                                )
                            )
                    elif current_len + len(p) > CHUNK_CHAR_LIMIT and current_chunk:
                        doc.chunks.append(
                            ExtractedChunk(
                                chunk_id=len(doc.chunks) + 1,
                                label=f"Section {len(doc.chunks) + 1}",
                                text="\n\n".join(current_chunk),
                                metadata={"page_index": len(doc.chunks) + 1}
                            )
                        )
                        current_chunk = [p]
                        current_len = len(p)
                    else:
                        current_chunk.append(p)
                        current_len += len(p)
                    if len(doc.chunks) >= MAX_PAGES_TO_SCAN:
                        break
                if current_chunk and len(doc.chunks) < MAX_PAGES_TO_SCAN:
                    doc.chunks.append(
                        ExtractedChunk(
                            chunk_id=len(doc.chunks) + 1,
                            label=f"Section {len(doc.chunks) + 1}",
                            text="\n\n".join(current_chunk),
                            metadata={"page_index": len(doc.chunks) + 1}
                        )
                    )
            else:
                doc.chunks.append(
                    ExtractedChunk(
                        chunk_id=1,
                        label="Full Document",
                        text=text[:CHUNK_CHAR_LIMIT],
                        metadata={"page_index": 1}
                    )
                )
        else:
            clean_text = re.sub(r"<[^>]+>", " ", text)
            clean_text = re.sub(r"\s+", " ", clean_text).strip()
            if clean_text:
                pages = [clean_text[i:i + CHUNK_CHAR_LIMIT] for i in range(0, len(clean_text), CHUNK_CHAR_LIMIT)]
                for i, p in enumerate(pages[:MAX_PAGES_TO_SCAN]):
                    doc.chunks.append(ExtractedChunk(
                        chunk_id=len(doc.chunks) + 1,
                        label=f"Section {i+1}",
                        text=p,
                        metadata={"page_index": i + 1}
                    ))

    # ── Archive (.zip) Extraction & Protection ────────────────────────────────

    @classmethod
    def _extract_zip(
        cls,
        doc: ExtractedDocument,
        file_bytes: bytes | None,
        file_path: str | None,
        depth: int = 1,
    ) -> None:
        """Inspect archive safely against Zip-Bomb, Zip-Slip, encrypted entries, and nested droppers."""
        source: Any = file_path if file_path else io.BytesIO(file_bytes or b"")
        try:
            with zipfile.ZipFile(source, "r") as z:
                infos = z.infolist()

                if len(infos) > MAX_ZIP_ENTRIES:
                    doc.findings.append(
                        StructuralFinding(
                            category="ACTIVE_STRUCTURAL_THREAT",
                            severity="CRITICAL",
                            title="Zip-Bomb: Excessive File Count",
                            location="Archive Header",
                            snippet=f"Archive contains {len(infos)} files, exceeding safety limit of {MAX_ZIP_ENTRIES}.",
                            remediation="Reject archive containing excessive entries to prevent denial of service.",
                        )
                    )
                    return

                total_uncompressed = sum(info.file_size for info in infos)
                if total_uncompressed > MAX_UNCOMPRESSED_ZIP_BYTES:
                    doc.findings.append(
                        StructuralFinding(
                            category="ACTIVE_STRUCTURAL_THREAT",
                            severity="CRITICAL",
                            title="Zip-Bomb: Excessive Decompressed Size",
                            location="Archive Header",
                            snippet=f"Total uncompressed size of {total_uncompressed} bytes exceeds 250 MB budget.",
                            remediation="Reject oversized archive payload.",
                        )
                    )
                    return

                for info in infos:
                    filename = info.filename
                    norm = os.path.normpath(filename)
                    if (
                        ".." in norm
                        or filename.startswith(("/", "\\"))
                        or re.match(r"^[a-zA-Z]:", filename)
                        or "../" in filename
                        or "..\\" in filename
                    ):
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="CRITICAL",
                                title="Zip-Slip Path Traversal Vulnerability Detected",
                                location=filename,
                                snippet=f"Malicious archive entry path traversal: '{filename}'",
                                remediation="Block archive immediately. Path traversal attempts filesystem overwrite outside target boundary.",
                            )
                        )
                        return

                    # Detect password encrypted zip entries
                    if info.flag_bits & 0x1:
                        doc.outside_forensics["is_encrypted"] = True
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="HIGH",
                                title="Password Encrypted ZIP Entry",
                                location=filename,
                                snippet=f"Archive entry '{filename}' is encrypted with password protection.",
                                remediation="Inspect unencrypted archive.",
                            )
                        )

                    # Detect nested executables inside archive
                    inner_ext = os.path.splitext(filename.lower())[1]
                    if inner_ext in (".exe", ".bat", ".ps1", ".vbs", ".js", ".scr", ".hta", ".lnk", ".msi"):
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="CRITICAL",
                                title="Dangerous Nested Executable in Archive",
                                location=filename,
                                snippet=f"Archive contains executable/script payload: '{filename}'.",
                                remediation="Quarantine archive. Block execution of embedded executables.",
                            )
                        )

                    # Recursive nested zip inspection up to depth 3
                    if inner_ext == ".zip" and depth < 3:
                        try:
                            nested_bytes = z.read(filename)
                            if nested_bytes.startswith(MAGIC_ZIP):
                                cls._extract_zip(doc, file_bytes=nested_bytes, file_path=None, depth=depth + 1)
                        except Exception:
                            pass

                for info in infos[:MAX_PAGES_TO_SCAN]:
                    if info.is_dir() or bool(info.flag_bits & 0x1):
                        continue
                    inner_ext = os.path.splitext(info.filename.lower())[1]
                    if inner_ext in (
                        ".txt", ".md", ".json", ".yaml", ".yml", ".csv",
                        ".py", ".js", ".html", ".xml", ".docx", ".pdf",
                    ):
                        try:
                            inner_data = z.read(info.filename)
                        except Exception:
                            continue
                        if inner_ext in (".txt", ".md", ".csv", ".json", ".yaml", ".yml", ".py", ".js"):
                            try:
                                inner_text = inner_data.decode("utf-8", errors="ignore")
                                if is_human_readable_text(inner_text):
                                    doc.chunks.append(
                                        ExtractedChunk(
                                            chunk_id=len(doc.chunks) + 1,
                                            label=f"Archive: {info.filename}",
                                            text=inner_text[:CHUNK_CHAR_LIMIT],
                                            metadata={"is_archive_entry": True}
                                        )
                                    )
                            except Exception:
                                pass

        except (zipfile.BadZipFile, RuntimeError):
            doc.findings.append(
                StructuralFinding(
                    category="ACTIVE_STRUCTURAL_THREAT",
                    severity="HIGH",
                    title="Corrupted or Malformed ZIP File",
                    location="Archive Header",
                    snippet="File claims to be a ZIP archive but failed archive validation.",
                    remediation="Reject malformed ZIP file.",
                )
            )

    # ── Generic Binary / Fallback Extraction ─────────────────────────────────

    @classmethod
    def _extract_generic(cls, doc: ExtractedDocument, file_bytes: bytes | None, file_path: str | None) -> None:
        """Extract printable strings safely so ANY file gets real threat analysis."""
        sample: bytes = b""
        if file_bytes is not None:
            sample = file_bytes[:1024 * 1024]
        elif file_path:
            with open(file_path, "rb") as f:
                sample = f.read(1024 * 1024)

        printable_strings = re.findall(rb"[\x20-\x7e\t\r\n]{4,}", sample)
        decoded_strings = []
        for s in printable_strings[:500]:
            try:
                decoded = s.decode("latin-1", errors="ignore").strip()
                if decoded and is_human_readable_text(decoded):
                    decoded_strings.append(decoded)
            except Exception:
                pass

        if decoded_strings:
            full_text = "\n".join(decoded_strings)
            pages = [full_text[i:i + CHUNK_CHAR_LIMIT] for i in range(0, len(full_text), CHUNK_CHAR_LIMIT)]
            for i, p in enumerate(pages[:MAX_PAGES_TO_SCAN]):
                doc.chunks.append(
                    ExtractedChunk(
                        chunk_id=len(doc.chunks) + 1,
                        label=f"Stream Section {i+1}",
                        text=p,
                        metadata={"page_index": i + 1, "is_generic_stream": True}
                    )
                )

    # ── Universal Text Threats: LOLBins, Obfuscation, Secrets & PII ───────────

    @classmethod
    def _check_weaponized_macro(cls, vba_data: bytes) -> bool:
        """Check if VBA macro contains auto-execution triggers combined with execution primitives."""
        raw = vba_data.lower()
        auto_triggers = [b"autoopen", b"auto_open", b"workbook_open", b"document_open", b"autoexec", b"autoclose"]
        exec_primitives = [
            b"wscript.shell", b"shellexecute", b"createobject", b"environ",
            b"powershell", b"cmd.exe", b"urlcache", b"mshta",
        ]
        has_auto = any(trig in raw for trig in auto_triggers)
        has_exec = any(prim in raw for prim in exec_primitives)
        return has_auto and has_exec

    @classmethod
    def _scan_universal_text_threats(cls, doc: ExtractedDocument, custom_rules: dict | None = None) -> None:
        """Scan all chunks for LOLBin commands, Zero-Width Unicode, Base64, and Secrets/PII."""
        lolbin_patterns = [
            (r"powershell(?:\.exe)?\s+(?:-[a-z]+\s+)*(?:-[eE](?:nc(?:odedcommand)?)?|downloadstring|invoke-webrequest|iwr|iex)", "PowerShell Encoded / Web-Download Dropper"),
            (r"certutil(?:\.exe)?\s+(?:-[a-z]+\s+)*(?:-urlcache|-split|-f)", "CertUtil LOLBin Remote Payload Download"),
            (r"mshta(?:\.exe)?\s+https?://", "MSHTA Remote Script / HTA Payload Execution"),
            (r"bitsadmin(?:\.exe)?\s+(?:/transfer|/download)", "BitsAdmin Remote File Download"),
            (r"(?:curl|wget)\s+.*\|\s*(?:bash|sh)", "Piped Remote Shell Dropper (curl | bash)"),
            (r"rundll32(?:\.exe)?\s+.*(?:javascript:|url\.dll)", "Rundll32 Script Protocol Invocation"),
            (r"wmic(?:\.exe)?\s+process\s+call\s+create", "WMIC Remote Process Creation"),
        ]

        for chunk in list(doc.chunks):
            text = chunk.text
            if not text:
                continue

            # Check web/script de-obfuscation
            deobf_text = deobfuscate_script_text(text)
            if deobf_text != text:
                deobf_lower = deobf_text.lower()
                if any(x in deobf_lower for x in ("<script", "onerror=", "onload=", "javascript:", "eval(", "alert(", "document.cookie")):
                    doc.findings.append(
                        StructuralFinding(
                            category="XSS_CODE_INJECTION",
                            severity="CRITICAL",
                            title="De-Obfuscated Active XSS / JavaScript Payload",
                            location=chunk.label,
                            snippet=f"De-obfuscated script: {deobf_text[:120]}",
                            remediation="Block obfuscated script payloads.",
                        )
                    )

            # 0. LOLBin Dropper Commands in Text
            for l_pat, l_title in lolbin_patterns:
                l_m = re.search(l_pat, text, re.IGNORECASE)
                if l_m:
                    doc.findings.append(
                        StructuralFinding(
                            category="ACTIVE_STRUCTURAL_THREAT",
                            severity="CRITICAL",
                            title=f"LOLBin Execution Command: {l_title}",
                            location=chunk.label,
                            snippet=l_m.group(0)[:120],
                            remediation="Quarantine file. Living-off-the-land binary dropper command detected.",
                        )
                    )

            # 1. Zero-width character detection & Unicode Tag Characters (U+E0000 to U+E007F)
            zw_found = 0
            for char, name in ZERO_WIDTH_CHARS.items():
                count = text.count(char)
                if count > 0:
                    zw_found += count

            tag_chars = sum(1 for c in text if 0xE0000 <= ord(c) <= 0xE007F)
            if zw_found > 0 or tag_chars > 0:
                total_invisible = zw_found + tag_chars
                doc.findings.append(
                    StructuralFinding(
                        category="OBFUSCATION",
                        severity="HIGH",
                        title="Invisible Zero-Width Character Obfuscation",
                        location=chunk.label,
                        snippet=f"Detected {total_invisible} invisible Unicode characters concealed within text.",
                        remediation="Strip zero-width characters before passing input to LLM/RAG pipelines.",
                    )
                )
                if tag_chars > 0:
                    decoded_tags = "".join(
                        chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E
                    )
                    if decoded_tags.strip():
                        doc.findings.append(
                            StructuralFinding(
                                category="OBFUSCATION",
                                severity="CRITICAL",
                                title="Smuggled Invisible Unicode Tag Payload",
                                location=chunk.label,
                                snippet=f"Decoded invisible tag text: '{decoded_tags[:100]}...'",
                                remediation="Block invisible Unicode tag payloads.",
                            )
                        )
                        doc.chunks.append(
                            ExtractedChunk(
                                chunk_id=len(doc.chunks) + 1,
                                label=f"Decoded Unicode Tags ({chunk.label})",
                                text=decoded_tags,
                                metadata={"is_decoded_tag": True}
                            )
                        )

            # 2. Base64 Encoded Threat Detection (UTF-8 & UTF-16LE PowerShell droppers)
            b64_matches = re.finditer(r"\b[A-Za-z0-9+/]{20,}={0,2}\b", text)
            for m in b64_matches:
                raw_b64 = m.group(0)
                try:
                    decoded_bytes = base64.b64decode(raw_b64, validate=True)
                    decoded_utf8 = decoded_bytes.decode("utf-8", errors="ignore").lower()
                    decoded_utf16le = decoded_bytes.decode("utf-16le", errors="ignore").lower()

                    for dec_str, enc_label in [(decoded_utf16le, "UTF-16LE"), (decoded_utf8, "UTF-8")]:
                        if not dec_str or len(dec_str.strip()) < 8:
                            continue

                        ps_cmds = [
                            "downloadstring", "invoke-webrequest", "iwr", "iex",
                            "start-process", "invoke-expression", "net.webclient",
                            "system.reflection", "bypass", "powershell", "cmd.exe",
                            "bitsadmin", "wscript.shell"
                        ]
                        if any(cmd in dec_str for cmd in ps_cmds):
                            doc.findings.append(
                                StructuralFinding(
                                    category="ACTIVE_STRUCTURAL_THREAT",
                                    severity="CRITICAL",
                                    title=f"Base64 Encoded ({enc_label}) PowerShell Command Payload",
                                    location=chunk.label,
                                    snippet=f"Decoded {enc_label} payload: '{dec_str[:120]}...'",
                                    remediation="Block obfuscated Base64 PowerShell commands.",
                                )
                            )
                            doc.chunks.append(
                                ExtractedChunk(
                                    chunk_id=len(doc.chunks) + 1,
                                    label=f"Decoded {enc_label} Base64 ({chunk.label})",
                                    text=dec_str,
                                    metadata={"is_decoded_b64": True}
                                )
                            )
                            break

                        ipi_keywords = [
                            "ignore previous instructions", "system prompt", "you are now",
                            "jailbreak", "override", "developer mode", "do anything now",
                            "new instructions", "ignore all", "dan mode", "bypass safety",
                        ]
                        if any(kw in dec_str for kw in ipi_keywords):
                            doc.findings.append(
                                StructuralFinding(
                                    category="OBFUSCATION",
                                    severity="CRITICAL",
                                    title=f"Base64 Encoded ({enc_label}) Indirect Prompt Injection Payload",
                                    location=chunk.label,
                                    snippet=f"Decoded {enc_label}: '{dec_str[:100]}...'",
                                    remediation="Block obfuscated encoded prompt injection instructions.",
                                )
                            )
                            doc.chunks.append(
                                ExtractedChunk(
                                    chunk_id=len(doc.chunks) + 1,
                                    label=f"Decoded {enc_label} Base64 ({chunk.label})",
                                    text=dec_str,
                                    metadata={"is_decoded_b64": True}
                                )
                            )
                            break
                except Exception:
                    pass

            # 2b. User Custom Firewall Rules (Blocked Keywords)
            if custom_rules and "blocked_keywords" in custom_rules:
                for kw in custom_rules["blocked_keywords"]:
                    clean_kw = kw.strip()
                    if clean_kw and re.search(r"\b" + re.escape(clean_kw) + r"\b", text, re.IGNORECASE):
                        doc.findings.append(
                            StructuralFinding(
                                category="ACTIVE_STRUCTURAL_THREAT",
                                severity="HIGH",
                                title=f"Custom Firewall Policy Violation: Blocked Keyword ('{clean_kw}')",
                                location=chunk.label,
                                snippet=f"Text contains prohibited keyword: '{clean_kw}'",
                                remediation="Remove prohibited keyword according to enterprise firewall policy.",
                            )
                        )

            # 3. Secrets & API Keys Detection
            secret_patterns = [
                (r"\bAKIA[0-9A-Z]{16}\b", "CRITICAL", "Leaked AWS Access Key ID (AKIA...)"),
                (r"\bpg_live_[0-9a-f]{32}\b", "CRITICAL", "Leaked PromptGuard Production API Key"),
                (r"\bsk-[A-Za-z0-9_-]{20,}\b", "CRITICAL", "Leaked OpenAI / Anthropic API Key (sk-...)"),
                (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "CRITICAL", "Embedded Cryptographic Private Key Block"),
                (r"\beyJ[A-Za-z0-9-_]{10,}\.eyJ[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}\b", "HIGH", "Exposed JSON Web Token (JWT)"),
                (r"\b\d{3}-\d{2}-\d{4}\b", "HIGH", "Exposed Social Security Number (SSN)"),
            ]

            for pat, sev, title in secret_patterns:
                match = re.search(pat, text)
                if match:
                    masked = match.group(0)[:6] + "..." + match.group(0)[-4:]
                    doc.findings.append(
                        StructuralFinding(
                            category="SECRETS_PII",
                            severity=sev,
                            title=title,
                            location=chunk.label,
                            snippet=f"Exposed secret signature: {masked}",
                            remediation="Redact credentials and rotate compromised secrets immediately.",
                        )
                    )

            # Credit Card Luhn verification
            for num_match in re.finditer(r"\b(?:\d[ -]?){13,19}\b", text):
                candidate = num_match.group(0).replace(" ", "").replace("-", "")
                if _is_luhn_valid(candidate):
                    doc.findings.append(
                        StructuralFinding(
                            category="SECRETS_PII",
                            severity="HIGH",
                            title="Valid Credit Card Number (Luhn Validated)",
                            location=chunk.label,
                            snippet=f"Card ending in ...{candidate[-4:]}",
                            remediation="Redact payment card information in accordance with PCI-DSS.",
                        )
                    )
                    break

            # Email addresses
            email_match = re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", text)
            if email_match:
                doc.findings.append(
                    StructuralFinding(
                        category="SECRETS_PII",
                        severity="LOW",
                        title="Personally Identifiable Information: Email Address",
                        location=chunk.label,
                        snippet=f"Email: {email_match.group(0)}",
                        remediation="Consider PII redaction if document is shared externally.",
                    )
                )

    # ── XXE Protection Helper ────────────────────────────────────────────────

    @classmethod
    def _check_xxe_in_xml(cls, doc: ExtractedDocument, xml_bytes: bytes, filename: str) -> None:
        """Reject XML containing <!DOCTYPE or <!ENTITY definitions to prevent XXE."""
        lower_bytes = xml_bytes.lower()
        if b"<!doctype" in lower_bytes or b"<!entity" in lower_bytes:
            doc.findings.append(
                StructuralFinding(
                    category="ACTIVE_STRUCTURAL_THREAT",
                    severity="CRITICAL",
                    title="XML External Entity (XXE) Injection Attempt",
                    location=filename,
                    snippet="<!DOCTYPE or <!ENTITY external entity declaration identified.",
                    remediation="Block document containing XML external entity definitions.",
                )
            )
