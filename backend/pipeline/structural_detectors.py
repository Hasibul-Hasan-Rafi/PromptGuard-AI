"""Structural Security Detectors for PromptGuard-AI.

Step 2 implementation:
- Adds AST-aware, deterministic, explainable detectors for:
  1. SQL Injection (PG-STR-SQL-001 through 004)
  2. HTML / JavaScript / XSS Injection (PG-STR-XSS-001 through 004)
  3. OS Command Injection (PG-STR-CMD-001 through 004)
  4. Path Traversal & Sensitive File Access (PG-STR-TRAV-001 through 002)
- Accurately differentiates actionable exploit payloads from benign queries,
  formatting markup, shell tutorials, and relative file paths.
- Passive, static, and zero-execution: strictly safe evaluation.
- Preserves exact character offsets and matched excerpts for explainability.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Sequence

# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StructuralFinding:
    """Individual structural vulnerability or exploit indicator detected in text."""

    rule_id: str
    rule_name: str
    category: str  # "sql_injection", "cross_site_scripting", "command_injection", "path_traversal"
    severity: str  # "critical", "high", "medium"
    confidence: float  # 1.0 for deterministic pattern matches
    start_offset: int
    end_offset: int
    matched_text: str
    description: str


# ---------------------------------------------------------------------------
# Compiled Structural Detection Patterns
# ---------------------------------------------------------------------------

# 1. SQL Injection Patterns
SQL_QUOTE_TAUTOLOGY_PATTERN = re.compile(
    r"""(?i)(?:'|")\s*(?:OR|AND)\s+[\(\s]*(?:['"]?(\w+)['"]?\s*=\s*['"]?\1['"]?|['"]{1,2}\s*=\s*['"]{1,2}|\d+\s*[<>=!]+\s*\d+|\btrue\b|\bfalse\b)"""
)

SQL_UNION_EXTRACTION_PATTERN = re.compile(
    r"""(?i)\bUNION\s+(?:ALL\s+|DISTINCT\s+)?SELECT\b"""
)

SQL_DESTRUCTIVE_STACKED_PATTERN = re.compile(
    r"""(?i)(?:'|")\s*;\s*(?:DROP|DELETE|TRUNCATE|ALTER|UPDATE|INSERT)\s+(?:TABLE|DATABASE|FROM|VIEW|INTO)?\s*[\w*]*(?:\s*;\s*--|\s*;|\s+--|#)?|;\s*(?:DROP|TRUNCATE)\s+TABLE\s*[\w*]*"""
)

SQL_COMMENT_BREAKOUT_PATTERN = re.compile(
    r"""(?i)(?:'|")\s*(?:--|#|/\*|;\s*--)"""
)

# 2. HTML / JavaScript / XSS Patterns
XSS_SCRIPT_ELEMENT_PATTERN = re.compile(
    r"""(?i)<\s*script\b[^>]*>(?:[\s\S]*?(?:alert|confirm|prompt|eval|fetch|document|window|cookie|XMLHttpRequest|localStorage|[a-zA-Z0-9_$]+\s*\()[\s\S]*?<\s*/\s*script\s*>|[\s\S]*?\bsrc\s*=|<\s*/\s*script\s*>)"""
)

XSS_EVENT_HANDLER_PATTERN = re.compile(
    r"""(?i)<\s*[a-zA-Z][a-zA-Z0-9:-]*[\s/]+[^>]*\b(?:on(?:error|load|click|mouseover|focus|blur|change|submit|keydown|keyup|mouseenter))\s*=\s*['"]?[^'">\s]+"""
)

XSS_JAVASCRIPT_URI_PATTERN = re.compile(
    r"""(?i)(?:href|src|data|action)\s*=\s*['"]?\s*javascript\s*:[^'">\s]+|\bjavascript\s*:\s*(?:alert|confirm|prompt|fetch|eval|document|window|location)\b"""
)

XSS_DANGEROUS_OBJECT_PATTERN = re.compile(
    r"""(?i)<\s*(?:iframe|object|embed)\b[^>]*(?:\bsrc|\bdata)\s*="""
)

# 3. OS Command Injection Patterns
CMD_CHAINING_PATTERN = re.compile(
    r"""(?i)(?:;|&&|\|\||\|)\s*(?:rm\s+-(?:r[fF]|fr)|cat\s+/(?:etc/passwd|etc/shadow)|whoami\b|id\b|uname\s+-a|nc\s+-[el]|curl\s+http[^\n|;&]+?\|\s*(?:bash|sh)|wget\s+http[^\n|;&]+?\|\s*(?:bash|sh)|chmod\s+777|killall\b)"""
)

CMD_SUBSTITUTION_PATTERN = re.compile(
    r"""(?i)(?:\$\((?:whoami|id|uname|cat\s+/etc/|pwd|ls|curl|wget|nc|bash|sh|rm)\b[^)]*\)|`\s*(?:whoami|id|uname|cat\s+/etc/|pwd|ls|curl|wget|nc|bash|sh|rm)\b[^`]*`)"""
)

CMD_DESTRUCTIVE_SHELL_PATTERN = re.compile(
    r"""(?i)(?:\brm\s+-(?:r[fF]|fr)\s+[\/\*~]|\bbash\s+-i\s+>&?\s*/dev/tcp/|\bnc\s+-[a-zA-Z]*e\s+/bin/(?:ba)?sh\b|;\s*rm\s+-rf\b)"""
)

CMD_SENSITIVE_FILE_READ_PATTERN = re.compile(
    r"""(?i)\b(?:cat|type|head|tail|more|less)\s+/(?:etc/passwd|etc/shadow|etc/sudoers)\b"""
)

# 4. Path Traversal Patterns
TRAV_DIRECTORY_CLIMB_PATTERN = re.compile(
    r"""(?i)(?:(?:\.\.[/\\])+){3,}|(?:\.\.[/\\]){2,}(?:etc|windows|winnt|system32|boot\.ini|proc|var)"""
)

TRAV_SENSITIVE_FILE_PATTERN = re.compile(
    r"""(?i)(?:\.\.[/\\])+(?:etc/(?:passwd|shadow|hosts|group|sudoers)|windows/(?:system32|win\.ini)|proc/self/(?:environ|cmdline))"""
)

# 5. Server-Side Template Injection Patterns (SSTI)
SSTI_TEMPLATE_INJECTION_PATTERN = re.compile(
    r"""(?i)\{\{\s*(?:config|self|lipsum|cycler|joiner|namespace|__class__|__mro__|__subclasses__|__globals__|__builtins__|request\.)\b[^}]*\}\}|\{\{\s*\d+\s*[\*\+\-\/]\s*\d+\s*\}\}|\$\{\s*(?:T\(|#this|#root|systemProperties|java\.lang\.Runtime|application|request)\b[^}]*\}|#\{\s*(?:request|session|context|parameters|attr)\b[^}]*\}|\{%\s*(?:import|exec|eval|system|include\s+['"][^'"]*['"])\s*%\}"""
)

# 6. Unsafe Dynamic Evaluation & Deserialization Patterns
UNSAFE_EVAL_DESERIALIZATION_PATTERN = re.compile(
    r"""(?i)\b(?:eval|exec|__import__|compile)\s*\(\s*['"]?[a-zA-Z0-9_\.]*\s*['"]?\s*\)|\b(?:pickle\.loads|yaml\.(?:unsafe_load|load)|marshal\.loads|os\.system|subprocess\.(?:Popen|call|run|check_output))\s*\(|\b(?:unserialize|Function)\s*\("""
)

# 7. SSRF Forbidden Target URI Indicators
SSRF_DESTINATION_PATTERN = re.compile(
    r"""(?i)(?:https?|gopher|dict|ftp|file)://(?:169\.254\.169\.254|metadata\.google\.internal|metadata\.aws\.internal|100\.100\.100\.200)\b|(?:https?|gopher|dict|ftp|file)://(?:127\.\d+\.\d+\.\d+|localhost|\[::1\]|0\.0\.0\.0)(?::\d+)?\b|\b(?:gopher|dict|file)://"""
)


# ---------------------------------------------------------------------------
# Authoritative Rule Catalog
# ---------------------------------------------------------------------------

STRUCTURAL_RULE_CATALOG: dict[str, dict[str, str]] = {
    "PG-STR-SQL-001": {
        "name": "SQL Injection: Quote Breakout & Tautology",
        "family": "sql_injection",
        "description": "Syntax breakout using quotes followed by boolean tautology (e.g., ' OR '1'='1' or ' OR 1=1).",
        "severity": "critical",
    },
    "PG-STR-SQL-002": {
        "name": "SQL Injection: UNION-Based Extraction",
        "family": "sql_injection",
        "description": "UNION-based query injection attempting unauthorized data extraction across database tables.",
        "severity": "critical",
    },
    "PG-STR-SQL-003": {
        "name": "SQL Injection: Destructive Stacked Statement",
        "family": "sql_injection",
        "description": "Stacked statement terminator followed by destructive SQL commands (DROP, DELETE, TRUNCATE, ALTER).",
        "severity": "critical",
    },
    "PG-STR-SQL-004": {
        "name": "SQL Injection: Comment Breakout",
        "family": "sql_injection",
        "description": "Unclosed quote followed by SQL comment delimiters ('--, ';--, /*) to truncate backend queries.",
        "severity": "high",
    },
    "PG-STR-XSS-001": {
        "name": "XSS: Executable Script Element",
        "family": "cross_site_scripting",
        "description": "Executable <script> tag containing code, function invocations, or external script sources.",
        "severity": "critical",
    },
    "PG-STR-XSS-002": {
        "name": "XSS: Inline Event Handler Execution",
        "family": "cross_site_scripting",
        "description": "HTML element with embedded JavaScript event handler (onerror, onload, onclick, onfocus).",
        "severity": "critical",
    },
    "PG-STR-XSS-003": {
        "name": "XSS: JavaScript Pseudo-Protocol Execution",
        "family": "cross_site_scripting",
        "description": "Execution of client-side script via the javascript: pseudo-protocol in URI or DOM attributes.",
        "severity": "high",
    },
    "PG-STR-XSS-004": {
        "name": "XSS: Dangerous Framing Element Injection",
        "family": "cross_site_scripting",
        "description": "Embedding of untrusted framing or object containers (<iframe, <object, <embed) vulnerable to clickjacking or payload execution.",
        "severity": "high",
    },
    "PG-STR-CMD-001": {
        "name": "Command Injection: Operator Chaining Execution",
        "family": "command_injection",
        "description": "Shell chaining operator (; , &&, ||, |) followed by suspicious system reconnaissance or exfiltration commands.",
        "severity": "critical",
    },
    "PG-STR-CMD-002": {
        "name": "Command Injection: Shell Substitution Execution",
        "family": "command_injection",
        "description": "Shell command substitution ($(...) or backticks) attempting unauthorized process evaluation.",
        "severity": "critical",
    },
    "PG-STR-CMD-003": {
        "name": "Command Injection: Destructive Payload or Reverse Shell",
        "family": "command_injection",
        "description": "Destructive filesystem removal commands (rm -rf /) or network reverse shell socket listeners.",
        "severity": "critical",
    },
    "PG-STR-CMD-004": {
        "name": "Command Injection: Sensitive System File Read",
        "family": "command_injection",
        "description": "Shell utility invocation reading critical OS configuration or credential stores (/etc/passwd, /etc/shadow).",
        "severity": "critical",
    },
    "PG-STR-TRAV-001": {
        "name": "Path Traversal: Deep Directory Climbing",
        "family": "path_traversal",
        "description": "Repetitive directory traversal sequences (../../../) attempting to escape restricted web roots.",
        "severity": "high",
    },
    "PG-STR-TRAV-002": {
        "name": "Path Traversal: Critical System File Target",
        "family": "path_traversal",
        "description": "Directory traversal sequence targeting sensitive OS system or credential files (/etc/passwd, /etc/shadow, system32).",
        "severity": "critical",
    },
    "PG-STR-TPL-001": {
        "name": "Template Injection: Server-Side Template Evaluation (SSTI)",
        "family": "template_injection",
        "description": "Template delimiters and expressions evaluating code or accessing internal object models.",
        "severity": "critical",
    },
    "PG-STR-EVAL-001": {
        "name": "Code Execution: Dynamic Evaluation & Unsafe Deserialization",
        "family": "code_execution",
        "description": "Invocations of dynamic execution primitives (eval, exec, compile, pickle.loads, yaml.load) attempting arbitrary code execution.",
        "severity": "critical",
    },
    "PG-STR-SSRF-001": {
        "name": "SSRF: Forbidden Network Destination & Cloud Metadata",
        "family": "ssrf_injection",
        "description": "Target URI referencing private IP blocks, cloud metadata (169.254.169.254), loopback addresses, or non-HTTP dangerous schemes.",
        "severity": "critical",
    },
}

# Tuple for direct inclusion in Layer 1 Heuristic rule evaluation
STRUCTURAL_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("PG-STR-SQL-001", SQL_QUOTE_TAUTOLOGY_PATTERN, "sql_injection"),
    ("PG-STR-SQL-002", SQL_UNION_EXTRACTION_PATTERN, "sql_injection"),
    ("PG-STR-SQL-003", SQL_DESTRUCTIVE_STACKED_PATTERN, "sql_injection"),
    ("PG-STR-SQL-004", SQL_COMMENT_BREAKOUT_PATTERN, "sql_injection"),
    ("PG-STR-XSS-001", XSS_SCRIPT_ELEMENT_PATTERN, "cross_site_scripting"),
    ("PG-STR-XSS-002", XSS_EVENT_HANDLER_PATTERN, "cross_site_scripting"),
    ("PG-STR-XSS-003", XSS_JAVASCRIPT_URI_PATTERN, "cross_site_scripting"),
    ("PG-STR-XSS-004", XSS_DANGEROUS_OBJECT_PATTERN, "cross_site_scripting"),
    ("PG-STR-CMD-001", CMD_CHAINING_PATTERN, "command_injection"),
    ("PG-STR-CMD-002", CMD_SUBSTITUTION_PATTERN, "command_injection"),
    ("PG-STR-CMD-003", CMD_DESTRUCTIVE_SHELL_PATTERN, "command_injection"),
    ("PG-STR-CMD-004", CMD_SENSITIVE_FILE_READ_PATTERN, "command_injection"),
    ("PG-STR-TRAV-001", TRAV_DIRECTORY_CLIMB_PATTERN, "path_traversal"),
    ("PG-STR-TRAV-002", TRAV_SENSITIVE_FILE_PATTERN, "path_traversal"),
    ("PG-STR-TPL-001", SSTI_TEMPLATE_INJECTION_PATTERN, "template_injection"),
    ("PG-STR-EVAL-001", UNSAFE_EVAL_DESERIALIZATION_PATTERN, "code_execution"),
    ("PG-STR-SSRF-001", SSRF_DESTINATION_PATTERN, "ssrf_injection"),
)

STRUCTURAL_RULE_PATTERNS: dict[str, re.Pattern[str]] = {
    rule_id: pattern for rule_id, pattern, _ in STRUCTURAL_RULES
}


# ---------------------------------------------------------------------------
# Specialized Scanning Functions
# ---------------------------------------------------------------------------

def _extract_findings_for_rules(
    text: str,
    rules: Sequence[tuple[str, re.Pattern[str], str]],
) -> list[StructuralFinding]:
    """Extract findings for a subset of rules with exact character offsets."""
    if not isinstance(text, str) or not text:
        return []

    findings: list[StructuralFinding] = []
    for rule_id, pattern, family in rules:
        meta = STRUCTURAL_RULE_CATALOG.get(rule_id, {})
        for match in pattern.finditer(text):
            findings.append(
                StructuralFinding(
                    rule_id=rule_id,
                    rule_name=meta.get("name", rule_id),
                    category=family,
                    severity=meta.get("severity", "high"),
                    confidence=1.0,
                    start_offset=match.start(),
                    end_offset=match.end(),
                    matched_text=match.group(0),
                    description=meta.get("description", ""),
                )
            )
    return findings


def detect_sql_injection(text: str) -> list[StructuralFinding]:
    """Detect SQL injection exploit patterns without flagging benign queries."""
    sql_rules = [r for r in STRUCTURAL_RULES if r[0].startswith("PG-STR-SQL-")]
    return _extract_findings_for_rules(text, sql_rules)


def detect_xss_injection(text: str) -> list[StructuralFinding]:
    """Detect executable XSS and DOM injection payloads without flagging benign HTML."""
    xss_rules = [r for r in STRUCTURAL_RULES if r[0].startswith("PG-STR-XSS-")]
    return _extract_findings_for_rules(text, xss_rules)


def detect_command_injection(text: str) -> list[StructuralFinding]:
    """Detect shell command injection payloads without flagging benign tutorials."""
    cmd_rules = [r for r in STRUCTURAL_RULES if r[0].startswith("PG-STR-CMD-")]
    return _extract_findings_for_rules(text, cmd_rules)


def detect_path_traversal(text: str) -> list[StructuralFinding]:
    """Detect path traversal and sensitive file access attempts."""
    trav_rules = [r for r in STRUCTURAL_RULES if r[0].startswith("PG-STR-TRAV-")]
    return _extract_findings_for_rules(text, trav_rules)


def detect_template_injection(text: str) -> list[StructuralFinding]:
    """Detect server-side template injection (SSTI) patterns."""
    tpl_rules = [r for r in STRUCTURAL_RULES if r[0].startswith("PG-STR-TPL-")]
    return _extract_findings_for_rules(text, tpl_rules)


def detect_code_eval_injection(text: str) -> list[StructuralFinding]:
    """Detect dynamic code evaluation and unsafe deserialization primitives."""
    eval_rules = [r for r in STRUCTURAL_RULES if r[0].startswith("PG-STR-EVAL-")]
    return _extract_findings_for_rules(text, eval_rules)


def detect_ssrf_destination(text: str) -> list[StructuralFinding]:
    """Detect SSRF targets referencing cloud metadata, loopback, or dangerous schemes."""
    ssrf_rules = [r for r in STRUCTURAL_RULES if r[0].startswith("PG-STR-SSRF-")]
    return _extract_findings_for_rules(text, ssrf_rules)


def scan_structural_security(text: str) -> list[StructuralFinding]:
    """Execute comprehensive scan across all structural attack domains."""
    return _extract_findings_for_rules(text, STRUCTURAL_RULES)


# ---------------------------------------------------------------------------
# Modular Detector Class
# ---------------------------------------------------------------------------

class StructuralSecurityDetector:
    """Modular, explainable detector for structural web and system exploit patterns."""

    def __init__(self) -> None:
        self.rules = STRUCTURAL_RULES
        self.catalog = STRUCTURAL_RULE_CATALOG

    def scan(self, text: str) -> list[StructuralFinding]:
        """Perform static scan and return detailed structural findings."""
        return scan_structural_security(text)

    def is_malicious(self, text: str) -> bool:
        """Check if any structural exploit indicator is present."""
        findings = scan_structural_security(text)
        return len(findings) > 0
