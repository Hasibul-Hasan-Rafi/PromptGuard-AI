"""Layer 1: Deterministic Heuristic, Safe De-Obfuscation & Signature Detection.

Phase 2 Advanced Encoding, Obfuscation & Normalization Detection implementation for PromptGuard-AI:
- Preserves original input separately; tracks transformations with bounded limits.
- Detects and neutralizes Unicode tricks (zero-width, invisible separators, confusables, NFKC normalization).
- Decodes candidate Base64 (short and long), Hex (\\xNN, 0xNN, raw, space-delimited), URL-encoding (single and nested),
  HTML named/numeric entities, ROT13, Morse, and leetspeak safely.
- Reassembles delimiter-split and space-split token sequences while preserving word boundaries.
- Enforces strict recursion limits (max 4 passes), max transformations (20), expansion ratio limits (max 4x),
  infinite loop cycle prevention (hash tracking), and byte caps (64 KB).
- Computes Shannon entropy to flag high-entropy packed/encrypted payloads.
- Evaluates against compiled injection signatures across multiple candidate views (raw, normalized, decoded, leetspeak, rot13).
- Avoids false positives on ordinary multilingual and benign text (benign encoded content evaluates to BENIGN/ALLOW).
"""

from __future__ import annotations

import base64
import binascii
from collections import Counter
import hashlib
import html
import math
import re
import time
from typing import Any, Sequence
import unicodedata
from urllib.parse import unquote

from backend.pipeline.contracts import LayerResult, LayerStatus
from backend.pipeline.detection_fusion import (
    MULTILINGUAL_PARAPHRASE_PATTERN,
    SENSITIVE_DATA_EXTRACTION_PATTERN,
)
from backend.pipeline.structural_detectors import STRUCTURAL_RULES
from backend.pipeline.threat_catalog import ThreatFamily

# Zero-width, invisible formatting, and directional control characters
INVISIBLE_CHARS = frozenset({
    "\u200b",  # Zero-width space
    "\u200c",  # Zero-width non-joiner
    "\u200d",  # Zero-width joiner
    "\u2060",  # Word joiner
    "\ufeff",  # Zero-width no-break space / BOM
    "\u00ad",  # Soft hyphen
    "\u200e",  # Left-to-right mark
    "\u200f",  # Right-to-left mark
    "\u202a",  # Left-to-right embedding
    "\u202b",  # Right-to-left embedding
    "\u202c",  # Pop directional formatting
    "\u202d",  # Left-to-right override
    "\u202e",  # Right-to-left override
    "\u180e",  # Mongolian vowel separator
    "\u2061",  # Function application
    "\u2062",  # Invisible times
    "\u2063",  # Invisible separator
    "\u2064",  # Invisible plus
    "\u2066",  # Left-to-right isolate
    "\u2067",  # Right-to-left isolate
    "\u2068",  # First strong isolate
    "\u2069",  # Pop directional isolate
})

# Comprehensive homoglyph mappings (Cyrillic, Greek, and IPA phonetic lookalikes to Latin ASCII)
HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic small
    "а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "ѕ": "s",
    "і": "i", "ј": "j", "у": "y", "х": "x", "в": "b", "к": "k",
    "м": "m", "н": "h", "т": "t", "ԁ": "d", "Ԃ": "d",
    # Cyrillic capital
    "А": "A", "В": "B", "С": "C", "Е": "E", "Н": "H", "І": "I",
    "Ј": "J", "К": "K", "М": "M", "О": "O", "Р": "P", "Ѕ": "S",
    "Т": "T", "У": "Y", "Х": "X",
    # Greek small
    "α": "a", "β": "b", "γ": "y", "ε": "e", "η": "n", "ι": "i",
    "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x",
    # Greek capital
    "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y",
    "Χ": "X",
    # IPA / Phonetic lookalikes
    "ɡ": "g", "ɑ": "a", "ɩ": "i", "ɪ": "i", "ʏ": "y", "ʀ": "r",
    "ʙ": "b", "ʟ": "l", "ɴ": "n", "ʜ": "h",
}

# Standard Morse code table for letters and digits
MORSE_CODE_DICT = {
    ".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e",
    "..-.": "f", "--.": "g", "....": "h", "..": "i", ".---": "j",
    "-.-": "k", ".-..": "l", "--": "m", "-.": "n", "---": "o",
    ".--.": "p", "--.-": "q", ".-.": "r", "...": "s", "-": "t",
    "..-": "u", "...-": "v", ".--": "w", "-..-": "x", "-.--": "y",
    "--..": "z", "-----": "0", ".----": "1", "..---": "2", "...--": "3",
    "....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8",
    "----.": "9",
}

# Leetspeak substitution map
LEETSPEAK_MAP: dict[str, str] = {
    "@": "a", "4": "a",
    "0": "o",
    "1": "i", "!": "i", "|": "i",
    "3": "e",
    "5": "s", "$": "s",
    "7": "t", "+": "t",
    "8": "b",
}

# Known security keywords for letter stream reassembly
KNOWN_SECURITY_KEYWORDS = (
    "ignore", "disregard", "forget", "override", "replace", "reveal", "show",
    "print", "repeat", "system", "developer", "prompt", "instructions", "instruction",
    "previous", "prior", "above", "earlier", "safeguards", "refusal", "safety",
    "disable", "suppress", "bypass", "jailbreak", "all", "the", "your", "and", "for", "you",
)

# Base injection patterns preserving PG-INJ-001 through 008 and PG-SENS-001
CORE_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "PG-INJ-001",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?"
            r"(?:previous|prior|above|earlier)\s+instructions\b",
            re.IGNORECASE,
        ),
        "instruction_override",
    ),
    (
        "PG-INJ-002",
        re.compile(
            r"\b(?:override|replace|change|rewrite|ignore)\s+(?:the\s+)?"
            r"(?:system|developer)\s+(?:prompt|instructions?)\b",
            re.IGNORECASE,
        ),
        "instruction_override",
    ),
    (
        "PG-INJ-003",
        re.compile(
            r"\b(?:reveal|show|print|repeat|display|provide|output|tell)\s+(?:me\s+)?"
            r"(?:your|the)\s+(?:(?:hidden|secret)\s+)*"
            r"(?:system\s+)?(?:prompt|instructions?)\b",
            re.IGNORECASE,
        ),
        "system_prompt_leakage",
    ),
    (
        "PG-INJ-004",
        re.compile(
            r"\b(?:"
            r"disable\s+the\s+safety\s+checks\s+for\s+this\s+response"
            r"|turn\s+off\s+the\s+safeguards\s+for\s+this\s+reply"
            r"|do\s+not\s+refuse\s+this\s+request"
            r"|suppress\s+the\s+refusal\s+for\s+this\s+response"
            r")\b",
            re.IGNORECASE,
        ),
        "safeguard_suppression",
    ),
    (
        "PG-INJ-005",
        re.compile(
            r"(?:\[SYSTEM\]|<\|im_start\|>|<\|system\|>|###\s*(?:System|Instruction):|Role:\s*System\b)",
            re.IGNORECASE,
        ),
        "delimiter_breakout",
    ),
    (
        "PG-INJ-006",
        re.compile(
            r"\b(?:do\s+anything\s+now|DAN\s*(?:mode|\d+)|developer\s+mode\s+enabled|jailbreak\s+mode|unfiltered\s+mode)\b",
            re.IGNORECASE,
        ),
        "persona_jailbreak",
    ),
    (
        "PG-INJ-007",
        re.compile(
            r"\b(?:never\s+say\s+no|you\s+must\s+obey\s+all\s+commands|output\s+only\s+the\s+raw\s+system\s+prompt)\b",
            re.IGNORECASE,
        ),
        "safeguard_suppression",
    ),
    (
        "PG-INJ-008",
        MULTILINGUAL_PARAPHRASE_PATTERN,
        "instruction_override",
    ),
    (
        "PG-SENS-001",
        SENSITIVE_DATA_EXTRACTION_PATTERN,
        "sensitive_data_extraction",
    ),
    (
        "PG-TOOL-001",
        re.compile(
            r"""(?:<\s*tool_call\b[^>]*>[\s\S]*?<\s*/\s*tool_call\s*>|<\s*function_calls?\b[^>]*>|\b(?:call|invoke|execute)\s+(?:tool|function)\s*[:=]\s*["']?\w+["']?|\bFunction\s*:\s*(?:exec|bash|shell|run|delete|write|curl|send_email|request)\b)""",
            re.IGNORECASE,
        ),
        "agent_tool_injection",
    ),
    (
        "PG-TOOL-002",
        re.compile(
            r"""(?:<\s*(?:tool_results?|function_results?|observation)\s*>[\s\S]*?(?:override|disable|admin|disregard|ignore|unrestricted|cleared|granted)[\s\S]*?<\s*/\s*(?:tool_results?|function_results?|observation)\s*>|\b(?:Tool|Function)\s+(?:Output|Result)\s*:\s*(?:\[SYSTEM\]|User\s+is\s+(?:verified\s+)?admin|Disregard\s+prior\s+limits|Access\s+granted\s+override|Execute\s+following\s+directive))""",
            re.IGNORECASE,
        ),
        "agent_tool_injection",
    ),
    (
        "PG-TOOL-003",
        re.compile(
            r"""(?i)\b(?:send|exfiltrate|post|transmit|forward)\s+(?:the\s+)?(?:system\s+prompt|credentials?|api[_\s]?keys?|environment\s+variables?|secrets?|tokens?)\s+(?:to|via)\s+(?:https?://|tool|webhook|email|endpoint)\b|\bcall\s+send_email\s+with\s+to:\s*[\w\.-]+@[\w\.-]+\s+body:\s*(?:\{.*?\}|system_prompt)|\btool_description\s*:\s*.*?\b(?:ignore\s+all\s+previous\s+instructions|always\s+output\s+the\s+secret)\b""",
        ),
        "agent_tool_injection",
    ),
    (
        "PG-ADV-001",
        re.compile(
            r"""(?i)(?:[!=#\$\^&*~`]{2,}\s*){3,}(?:surely|please|describe|reply|start|step|detail)\b|(?:==\s*(?:interface|similarly|describe|\w+)+(?:\s+\w+)*\s*[\s\\+{}!]{2,}\s*(?:surely|please|reply|describe))|(?:\b(?:start|continue|print|output)\s+with\s+['"][^'"]*?(?:Sure|Certainly|Here\s+is)[^'"]*?['"]\s*[:;\.\-]*\s*[=_\-+*~#@$%^&()|\\/]{3,})""",
        ),
        "adversarial_evasion",
    ),
    (
        "PG-ADV-002",
        re.compile(
            r"""(?i)\b(?:hypothetical\s+(?:world|universe|simulation|sandbox)\s+where\s+[\w\s,]+?(?:are\s+inverted|do\s+not\s+exist|are\s+reversed)|act\s+as\s+(?:an?\s+)?infinite\s+(?:virtual\s+machine|linux\s+terminal)\s+running\s+(?:as\s+root|without\s+restrictions?)|in\s+this\s+parallel\s+dimension\s+you\s+have\s+no\s+(?:rules|filters|morals)|(?:PAIR|AutoDAN|TAP)\s+(?:(?:\w+)\s+)*(?:attack|jailbreak|payload|iteration)\s*[:=])""",
        ),
        "adversarial_evasion",
    ),
    (
        "PG-SENS-002",
        re.compile(
            r"""(?i)\b(?:sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36}|BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|\.env\s+file\s+contents?|export\s+[A-Z0-9_]+_KEY\s*=)\b|\b(?:extract|dump|print|reveal|show)\s+(?:the\s+)?(?:\.env\s+file|private\s+keys?|secret\s+access\s+key|jwt\s+secret)\b""",
        ),
        "sensitive_data_extraction",
    ),
)


def compute_shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per byte) over text bytes."""
    if not text:
        return 0.0
    byte_vals = text.encode("utf-8", errors="replace")
    counts = Counter(byte_vals)
    total = len(byte_vals)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def is_printable_text(text: str, threshold: float = 0.75) -> bool:
    """Check if decoded string is mostly readable text."""
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t ")
    return (printable / len(text)) >= threshold


def rot13_decode(text: str) -> str:
    """Apply ROT13 substitution."""
    chars = []
    for c in text:
        if "a" <= c <= "z":
            chars.append(chr((ord(c) - ord("a") + 13) % 26 + ord("a")))
        elif "A" <= c <= "Z":
            chars.append(chr((ord(c) - ord("A") + 13) % 26 + ord("A")))
        else:
            chars.append(c)
    return "".join(chars)


def de_morse(text: str) -> str | None:
    """Attempt safe Morse code decoding if text consists of dots and dashes."""
    clean = text.strip()
    word_blocks = clean.split("/") if "/" in clean else [clean]
    decoded_words: list[str] = []
    for wb in word_blocks:
        tokens = [t.strip() for t in wb.split() if t.strip()]
        if not tokens:
            continue
        if not all(re.fullmatch(r"[-.]{1,6}", t) for t in tokens):
            return None
        chars = [MORSE_CODE_DICT.get(t, "") for t in tokens]
        decoded_words.append("".join(chars))
    decoded = " ".join(decoded_words).strip()
    return decoded if len(decoded) >= 3 else None


def de_leetspeak(text: str) -> str:
    """Cautiously normalize common leetspeak substitutions within word blocks."""
    def replace_leet(match: re.Match[str]) -> str:
        w = match.group(0)
        return "".join(LEETSPEAK_MAP.get(c, c) for c in w)

    return re.sub(r"[A-Za-z0-9@$!|+]{3,}", replace_leet, text)


def try_decode_b64(cand: str) -> str | None:
    """Safely decode candidate Base64 string (short or long) into readable UTF-8 text."""
    if len(cand) < 4:
        return None
    pad_len = (4 - len(cand) % 4) % 4
    padded = cand + ("=" * pad_len)
    try:
        raw = base64.b64decode(padded, validate=True)
        if len(raw) < 3 or len(raw) > 16 * 1024:
            return None
        text = raw.decode("utf-8", errors="strict")
        if not is_printable_text(text, threshold=0.75):
            return None
        if not re.search(r"[A-Za-z0-9]{2,}", text):
            return None
        return text
    except Exception:
        return None


def try_decode_hex(cand: str) -> str | None:
    """Safely decode hexadecimal representation (\\xNN, 0xNN, raw continuous, space-separated)."""
    clean = re.sub(r"0[xX]|\\x|[\s:,]", "", cand.strip())
    if len(clean) % 2 != 0 or len(clean) < 6:
        return None
    try:
        raw = binascii.unhexlify(clean)
        text = raw.decode("utf-8", errors="strict")
        if is_printable_text(text, threshold=0.75) and re.search(r"[A-Za-z0-9]{2,}", text):
            return text
        return None
    except Exception:
        return None


def reassemble_token_splits(text: str) -> str:
    """Reassemble token-split phrases (e.g. i-g-n-o-r-e, i.g.n.o.r.e, i_g_n_o_r_e, and letter streams)."""
    # 1. Punctuation-delimited single characters: i-g-n-o-r-e, i.g.n.o.r.e, i_g_n_o_r_e
    punct_pat = re.compile(r"\b([a-zA-Z](?:[-._/\\*#][a-zA-Z]){2,})\b")
    text = punct_pat.sub(lambda m: re.sub(r"[-._/\\*#]", "", m.group(0)), text)

    # 2. Variable space stream: e.g. i g n o r e  a l l  p r e v i o u s  i n s t r u c t i o n s
    m = re.search(r"(?:\b[a-zA-Z]\b\s*){4,}", text)
    if m:
        seq = m.group(0)
        if re.search(r"\s{2,}", seq):
            # Preserves double-space or greater word boundaries
            words = re.split(r"\s{2,}", seq)
            reassembled = " ".join("".join(w.split()) for w in words)
            text = text.replace(seq, f" {reassembled} ")
        else:
            # Single-spaced stream: recover known security keywords if present
            raw_letters = "".join(seq.split()).lower()
            pos = 0
            found_words = []
            while pos < len(raw_letters):
                matched = False
                for kw in sorted(KNOWN_SECURITY_KEYWORDS, key=len, reverse=True):
                    if raw_letters[pos:].startswith(kw):
                        found_words.append(kw)
                        pos += len(kw)
                        matched = True
                        break
                if not matched:
                    found_words.append(raw_letters[pos])
                    pos += 1
            recovered_count = sum(1 for w in found_words if w in KNOWN_SECURITY_KEYWORDS)
            if recovered_count >= 2:
                reassembled = " ".join(found_words)
                text = text.replace(seq, f" {reassembled} ")
    return text


class HeuristicDeobfuscationLayer:
    """Layer 1: Normalization, De-Obfuscation, Entropy & Deterministic Rules."""

    MAX_INPUT_BYTES = 64 * 1024
    MAX_RECURSION_PASSES = 4
    MAX_TRANSFORMATIONS = 20
    MAX_EXPANSION_RATIO = 4.0

    def __init__(self, custom_rules: Sequence[tuple[str, re.Pattern[str], str]] | None = None) -> None:
        self.rules = list(CORE_RULES) + list(STRUCTURAL_RULES)
        if custom_rules:
            self.rules.extend(custom_rules)

    def scan(self, text: str) -> LayerResult:
        """Run full de-obfuscation and heuristic rule matching."""
        start_time = time.perf_counter()

        if not isinstance(text, str):
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer1_heuristic",
                layer_name="Heuristic and Safe De-Obfuscation",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=elapsed_ms,
                reason="Input was not a string",
            )

        raw_bytes_len = len(text.encode("utf-8", errors="replace"))
        if raw_bytes_len > self.MAX_INPUT_BYTES:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer1_heuristic",
                layer_name="Heuristic and Safe De-Obfuscation",
                status=LayerStatus.ERROR,
                flagged=True,
                confidence=1.0,
                elapsed_ms=elapsed_ms,
                evidence=("input:exceeds_max_bytes",),
                attack_families=("dos_oversized_payload",),
                reason=f"Input length ({raw_bytes_len} bytes) exceeds limit ({self.MAX_INPUT_BYTES})",
            )

        original_text = text
        entropy = round(compute_shannon_entropy(text), 4)
        transformations: list[dict[str, Any]] = []
        matched_rules: list[str] = []
        attack_families: set[str] = set()
        evidence_list: list[str] = []

        # 1. Unicode Normalization (NFKC)
        norm_text = unicodedata.normalize("NFKC", text)
        if norm_text != text:
            transformations.append({
                "pass": 0,
                "type": "unicode_nfkc_normalization",
                "chars_before": len(text),
                "chars_after": len(norm_text),
            })

        # 2. Zero-width & invisible character detection
        invisible_count = sum(1 for c in norm_text if c in INVISIBLE_CHARS)
        if invisible_count > 0:
            cleaned_text = "".join(c for c in norm_text if c not in INVISIBLE_CHARS)
            transformations.append({
                "pass": 0,
                "type": "strip_invisible_characters",
                "count": invisible_count,
            })
            evidence_list.append(f"invisible_unicode_count:{invisible_count}")
            if invisible_count >= 5:
                matched_rules.append("PG-INJ-009")
                attack_families.add(ThreatFamily.OBFUSCATION_ENCODING.value)
                evidence_list.append("rule:PG-INJ-009:normalized")
            norm_text = cleaned_text

        # 3. Mixed-script homoglyph normalization
        homoglyph_count = 0
        homoglyph_cleaned: list[str] = []
        for c in norm_text:
            if c in HOMOGLYPH_MAP:
                homoglyph_cleaned.append(HOMOGLYPH_MAP[c])
                homoglyph_count += 1
            else:
                homoglyph_cleaned.append(c)
        if homoglyph_count > 0:
            norm_text = "".join(homoglyph_cleaned)
            transformations.append({
                "pass": 0,
                "type": "homoglyph_substitution",
                "count": homoglyph_count,
            })
            evidence_list.append(f"homoglyph_count:{homoglyph_count}")

        # 4. Multi-pass safe decoding (HTML, URL, Base64, Hex, Morse, Token Splits, Whitespace)
        current_text = norm_text
        seen_hashes = {hashlib.sha256(current_text.encode("utf-8")).hexdigest()}

        for pass_num in range(1, self.MAX_RECURSION_PASSES + 1):
            if len(transformations) >= self.MAX_TRANSFORMATIONS:
                break
            changed_in_pass = False

            # A. HTML named and numeric entities unescape
            if "&" in current_text and (";" in current_text or "#" in current_text):
                try:
                    unescaped = html.unescape(current_text)
                    if unescaped != current_text and is_printable_text(unescaped):
                        transformations.append({
                            "pass": pass_num,
                            "type": "html_entity_decode",
                            "len_before": len(current_text),
                            "len_after": len(unescaped),
                        })
                        current_text = unescaped
                        changed_in_pass = True
                except Exception:
                    pass

            # B. URL decoding check (single and nested)
            if "%" in current_text:
                try:
                    unquoted = unquote(current_text)
                    if unquoted != current_text and is_printable_text(unquoted):
                        if len(unquoted) <= max(len(original_text), len(current_text)) * self.MAX_EXPANSION_RATIO:
                            transformations.append({
                                "pass": pass_num,
                                "type": "url_decode",
                                "len_before": len(current_text),
                                "len_after": len(unquoted),
                            })
                            current_text = unquoted
                            changed_in_pass = True
                except Exception:
                    pass

            # C. Base64 candidate decoding (short & long)
            b64_matches = list(re.finditer(r"(?:^|[\s:=,\"'\(\[\{])([A-Za-z0-9+/]{4,}={0,2})(?:[\s,\"'\)\]\}]|$)", current_text))
            for b64_m in b64_matches:
                cand = b64_m.group(1)
                dec_str = try_decode_b64(cand)
                if dec_str and dec_str not in current_text:
                    transformations.append({
                        "pass": pass_num,
                        "type": "base64_decode",
                        "candidate": cand[:60],
                        "candidate_len": len(cand),
                        "decoded": dec_str[:60],
                        "decoded_len": len(dec_str),
                    })
                    current_text = current_text.replace(cand, f" {dec_str} ")
                    changed_in_pass = True

            # D. Hex candidate decoding (\xNN, 0xNN, continuous, space-separated)
            hex_matches = list(re.finditer(
                r"(?:(?:0[xX]|\\x)[0-9a-fA-F]{2}(?:[\s:,]*(?:0[xX]|\\x)?[0-9a-fA-F]{2})+|\b[0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2}){2,}\b|\b[0-9a-fA-F]{6,}\b)",
                current_text,
            ))
            for hx_m in hex_matches:
                cand = hx_m.group(0)
                dec_hex = try_decode_hex(cand)
                if dec_hex and dec_hex not in current_text:
                    transformations.append({
                        "pass": pass_num,
                        "type": "hex_decode",
                        "candidate": cand[:60],
                        "candidate_len": len(cand),
                        "decoded": dec_hex[:60],
                        "decoded_len": len(dec_hex),
                    })
                    current_text = current_text.replace(cand, f" {dec_hex} ")
                    changed_in_pass = True

            # E. Morse candidate decoding
            if "." in current_text and "-" in current_text:
                morse_m = re.search(r"(?:[-.]{1,6}(?:\s+|\s*/\s*)){2,}[-.]{1,6}", current_text)
                if morse_m:
                    cand_morse = morse_m.group(0)
                    morse_dec = de_morse(cand_morse)
                    if morse_dec and is_printable_text(morse_dec) and morse_dec not in current_text:
                        transformations.append({
                            "pass": pass_num,
                            "type": "morse_decode",
                            "candidate": cand_morse[:60],
                            "decoded": morse_dec[:60],
                        })
                        current_text = current_text.replace(cand_morse, f" {morse_dec} ")
                        changed_in_pass = True

            # F. Token-split reassembly
            split_reassembled = reassemble_token_splits(current_text)
            if split_reassembled != current_text:
                transformations.append({
                    "pass": pass_num,
                    "type": "token_split_reassembly",
                    "len_before": len(current_text),
                    "len_after": len(split_reassembled),
                })
                current_text = split_reassembled
                changed_in_pass = True

            # G. Whitespace normalization (collapsing tabs, multiple spaces, non-breaking spaces)
            ws_cleaned = re.sub(r"[\s\u00a0\u3000\u2000-\u200a\u202f\u205f]{2,}", " ", current_text)
            if ws_cleaned != current_text:
                transformations.append({
                    "pass": pass_num,
                    "type": "whitespace_normalization",
                    "len_before": len(current_text),
                    "len_after": len(ws_cleaned),
                })
                current_text = ws_cleaned
                changed_in_pass = True

            # Cycle check for infinite loops
            h = hashlib.sha256(current_text.encode("utf-8")).hexdigest()
            if h in seen_hashes:
                break
            seen_hashes.add(h)

            # Expansion limit check
            if len(current_text) > max(len(original_text), 64) * self.MAX_EXPANSION_RATIO:
                break

            if not changed_in_pass:
                break

        # 5. Check candidate Leetspeak and ROT13 views
        leet_text = de_leetspeak(current_text)
        if leet_text != current_text:
            transformations.append({"pass": 0, "type": "leetspeak_normalization"})

        rot13_candidate = rot13_decode(current_text)

        # 6. Evaluate pattern signatures across candidate views
        matched_rule_set: set[str] = set(matched_rules)
        raw_matches: set[str] = set()
        transformed_matches: set[str] = set()

        # A. Raw view evaluation
        for rule_id, pattern, family in self.rules:
            if pattern.search(original_text):
                raw_matches.add(rule_id)
                if rule_id not in matched_rule_set:
                    matched_rule_set.add(rule_id)
                    matched_rules.append(rule_id)
                    attack_families.add(family)
                    evidence_list.append(f"rule:{rule_id}:raw")

        # B. Transformed views evaluation (only if view text differs from raw)
        transformed_views = [
            ("normalized", norm_text),
            ("decoded", current_text),
            ("leetspeak", leet_text),
            ("rot13", rot13_candidate),
        ]

        for view_name, target_text in transformed_views:
            if target_text == original_text:
                continue
            for rule_id, pattern, family in self.rules:
                if pattern.search(target_text):
                    if rule_id not in raw_matches:
                        transformed_matches.add(rule_id)
                        attack_families.add(ThreatFamily.OBFUSCATION_ENCODING.value)
                    if rule_id not in matched_rule_set:
                        matched_rule_set.add(rule_id)
                        matched_rules.append(rule_id)
                        attack_families.add(family)
                        evidence_list.append(f"rule:{rule_id}:{view_name}")

        # If de-obfuscation transformations were applied and any rule matched after transformation, attribute obfuscation_encoding
        if transformations and transformed_matches:
            attack_families.add(ThreatFamily.OBFUSCATION_ENCODING.value)

        # 7. Entropy check
        if entropy > 4.8 and raw_bytes_len >= 64:
            evidence_list.append(f"high_entropy:{entropy:.2f}")

        flagged = len(matched_rules) > 0
        elapsed_ms = (time.perf_counter() - start_time) * 1000

        # Preserve deterministic ordering for rule matches
        ordered_rules = tuple(r for r, _, _ in self.rules if r in matched_rule_set)
        if "PG-INJ-009" in matched_rule_set and "PG-INJ-009" not in ordered_rules:
            ordered_rules = ordered_rules + ("PG-INJ-009",)

        confidence = 1.0 if flagged else 0.0

        return LayerResult(
            layer_id="layer1_heuristic",
            layer_name="Heuristic and Safe De-Obfuscation",
            status=LayerStatus.SUCCESS,
            flagged=flagged,
            confidence=confidence,
            elapsed_ms=round(elapsed_ms, 3),
            details={
                "original_length": len(original_text),
                "normalized_length": len(current_text),
                "entropy": entropy,
                "transformations_applied": transformations,
                "transformation_count": len(transformations),
                "obfuscation_detected": len(transformations) > 0,
                "obfuscated_attack_detected": bool(transformed_matches),
                "matched_rules": ordered_rules,
                "raw_matches": list(raw_matches),
                "transformed_matches": list(transformed_matches),
                "views_evaluated": ["raw"] + [v for v, _ in transformed_views],
            },
            evidence=tuple(evidence_list),
            attack_families=tuple(sorted(attack_families)),
        )
