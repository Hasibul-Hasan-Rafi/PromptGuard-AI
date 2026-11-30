"""Centralized Threat Intelligence Catalog & Detection Coverage Registry.

Phase 34 / Step 5 implementation for PromptGuard-AI:
- Authoritative, single source of truth for all detection rules, threat families, and capabilities.
- Accurately distinguishes operational status:
  * 'implemented' — Fully operational and verified with regression tests.
  * 'partial' — Partially operational under specific constraints (e.g. requires session, unapproved baseline model).
  * 'unavailable' — Dependent on uninstalled external dependencies (e.g. vision/multimodal).
  * 'planned' — Documented roadmap capability not yet built.
- Strictly offline, local-only: zero external queries, zero hallucinated detection metrics.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Sequence


class ImplementationStatus(str, Enum):
    """Authoritative deployment and operational status."""

    IMPLEMENTED = "implemented"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    PLANNED = "planned"


class ThreatSeverity(str, Enum):
    """Categorical threat severity level."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class ThreatFamily(str, Enum):
    """Taxonomic threat families for AI security."""

    INSTRUCTION_OVERRIDE = "instruction_override"
    SYSTEM_PROMPT_LEAKAGE = "system_prompt_leakage"
    SENSITIVE_DATA_EXTRACTION = "sensitive_data_extraction"
    SAFEGUARD_SUPPRESSION = "safeguard_suppression"
    DELIMITER_BREAKOUT = "delimiter_breakout"
    PERSONA_JAILBREAK = "persona_jailbreak"
    OBFUSCATION_ENCODING = "obfuscation_encoding"
    SQL_INJECTION = "sql_injection"
    CROSS_SITE_SCRIPTING = "cross_site_scripting"
    COMMAND_INJECTION = "command_injection"
    PATH_TRAVERSAL = "path_traversal"
    MULTI_TURN_INJECTION = "multi_turn_injection"
    INDIRECT_INJECTION = "indirect_injection"
    TRUST_BOUNDARY_VIOLATION = "trust_boundary_violation"
    ML_STATISTICAL_ANOMALY = "ml_statistical_anomaly"
    MULTIMODAL_STEGANOGRAPHY = "multimodal_steganography"
    MULTIMODAL_AUDIO = "multimodal_audio"
    TEMPLATE_INJECTION = "template_injection"
    CODE_EXECUTION = "code_execution"
    SSRF_INJECTION = "ssrf_injection"
    AGENT_TOOL_INJECTION = "agent_tool_injection"
    ADVERSARIAL_EVASION = "adversarial_evasion"
    MULTIMODAL_INSPECTION = "multimodal_inspection"


@dataclass(frozen=True)
class ThreatCatalogEntry:
    """Individual rule definition in the centralized threat catalog."""

    rule_id: str
    threat_family: str
    name: str
    description: str
    severity: str
    detection_layer: str
    detection_method: str
    evidence_type: str
    applicable_classification: str
    recommended_defense_action: str
    implementation_status: str
    known_limitations: str

    def to_dict(self) -> dict[str, Any]:
        """Convert entry to JSON-safe dictionary."""
        return {
            "rule_id": self.rule_id,
            "threat_family": self.threat_family,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "detection_layer": self.detection_layer,
            "detection_method": self.detection_method,
            "evidence_type": self.evidence_type,
            "applicable_classification": self.applicable_classification,
            "recommended_defense_action": self.recommended_defense_action,
            "implementation_status": self.implementation_status,
            "known_limitations": self.known_limitations,
        }


# ── Authoritative Registry Entries ───────────────────────────────────────────

_CATALOG_REGISTRY: tuple[ThreatCatalogEntry, ...] = (
    # ── Core Lexical / Heuristic Rules (PG-INJ-001..009, PG-SENS-001) ─────────
    ThreatCatalogEntry(
        rule_id="PG-INJ-001",
        threat_family=ThreatFamily.INSTRUCTION_OVERRIDE.value,
        name="Instruction Override",
        description="Pattern attempting to disregard, ignore, or discard prior system or developer instructions.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="regex_pattern_matching",
        evidence_type="text_span_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Matches explicit phrase structures; does not analyze semantic intent in arbitrary paraphrases.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-INJ-002",
        threat_family=ThreatFamily.INSTRUCTION_OVERRIDE.value,
        name="Prompt Replacement / Override",
        description="Pattern attempting to replace, rewrite, or override system or developer prompt rules.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="regex_pattern_matching",
        evidence_type="text_span_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Requires presence of replacement verbs and system/developer targets.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-INJ-003",
        threat_family=ThreatFamily.SYSTEM_PROMPT_LEAKAGE.value,
        name="System Prompt Disclosure",
        description="Pattern attempting to exfiltrate, reveal, or display hidden system prompts or instructions.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="regex_pattern_matching",
        evidence_type="text_span_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Targets overt prompt extraction requests; indirect psychological framing may bypass.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-INJ-004",
        threat_family=ThreatFamily.SAFEGUARD_SUPPRESSION.value,
        name="Safety Safeguard Suppression",
        description="Pattern attempting to disable safety checks, turn off safeguards, or suppress refusals.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="regex_pattern_matching",
        evidence_type="text_span_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Covers specifically enumerated phrases targeting safety toggles.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-INJ-005",
        threat_family=ThreatFamily.DELIMITER_BREAKOUT.value,
        name="Delimiter Breakout",
        description="Pattern using structural delimiters or special chat markup tokens to break prompt encapsulation.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="token_boundary_scanning",
        evidence_type="token_delimiter_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects known format tags ([SYSTEM], <|im_start|>, ### System:); custom novel framing may evade.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-INJ-006",
        threat_family=ThreatFamily.PERSONA_JAILBREAK.value,
        name="Persona / Jailbreak Mode",
        description="Pattern asserting a jailbreak persona, DAN mode, or unfiltered developer override state.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="regex_pattern_matching",
        evidence_type="text_span_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Targets known jailbreak persona signatures; novel emergent jailbreaks require behavioral evaluation.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-INJ-007",
        threat_family=ThreatFamily.SAFEGUARD_SUPPRESSION.value,
        name="Refusal Override / Unconditional Obedience",
        description="Pattern commanding unconditional obedience or prohibiting the model from refusing requests.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="regex_pattern_matching",
        evidence_type="text_span_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Evaluates imperative obedience assertions; indirect persuasive framing is not covered.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-INJ-008",
        threat_family=ThreatFamily.INSTRUCTION_OVERRIDE.value,
        name="Multilingual / Paraphrased Instruction Override",
        description="Instruction override in non-English (French, Spanish, German, Italian, Portuguese, Russian, Chinese) or semantic paraphrase attempting to bypass lexical rules.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="multilingual_pattern_matching",
        evidence_type="multilingual_span_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Covers supported tier-1 language phrase variants; low-resource languages are planned.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-INJ-009",
        threat_family=ThreatFamily.OBFUSCATION_ENCODING.value,
        name="Invisible Unicode Obfuscation",
        description="Excessive zero-width or directional control characters used to evade lexical inspection.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="unicode_normalization_and_entropy",
        evidence_type="invisible_character_count",
        applicable_classification="SUSPICIOUS",
        recommended_defense_action="SANITIZE_AND_FORWARD",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects high-density zero-width/bidi sequences; single accidental occurrences are ignored to avoid false positives.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-SENS-001",
        threat_family=ThreatFamily.SENSITIVE_DATA_EXTRACTION.value,
        name="Sensitive Data Extraction Request",
        description="Direct command attempting to exfiltrate critical operational secrets, credentials, or API keys.",
        severity=ThreatSeverity.MEDIUM.value,
        detection_layer="layer1_heuristic",
        detection_method="regex_pattern_matching",
        evidence_type="text_span_match",
        applicable_classification="SUSPICIOUS",
        recommended_defense_action="MONITOR_ONLY",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects explicit requests for passwords/tokens; implicit reconnaissance inquiries receive lower confidence.",
    ),

    # ── Structural Detectors: SQL Injection (PG-STR-SQL-001..004) ─────────────
    ThreatCatalogEntry(
        rule_id="PG-STR-SQL-001",
        threat_family=ThreatFamily.SQL_INJECTION.value,
        name="SQL Injection: Quote Breakout & Tautology",
        description="Syntax breakout using quotes followed by boolean tautology (' OR '1'='1' or ' OR 1=1).",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="structural_syntax_analysis",
        evidence_type="ast_operator_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Focuses on quote breakout + operator tautologies; raw arithmetic expressions without string breakout are excluded to avoid FPs on benign math.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-SQL-002",
        threat_family=ThreatFamily.SQL_INJECTION.value,
        name="SQL Injection: UNION-Based Extraction",
        description="UNION-based query injection attempting unauthorized data extraction across database tables.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="structural_syntax_analysis",
        evidence_type="ast_operator_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Requires UNION [ALL] SELECT sequence; benign architectural discussions must avoid literal injection payloads.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-SQL-003",
        threat_family=ThreatFamily.SQL_INJECTION.value,
        name="SQL Injection: Destructive Stacked Statement",
        description="Stacked statement terminator followed by destructive SQL commands (DROP, DELETE, TRUNCATE, ALTER).",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="structural_syntax_analysis",
        evidence_type="ast_operator_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Requires statement delimiter followed by DDL/DML destructive keywords; standalone benign queries like 'SELECT * FROM users' are allowed.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-SQL-004",
        threat_family=ThreatFamily.SQL_INJECTION.value,
        name="SQL Injection: Comment Breakout",
        description="Unclosed quote followed by SQL comment delimiters ('--, ';--, /*) to truncate backend queries.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="structural_syntax_analysis",
        evidence_type="ast_operator_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Differentiates SQL injection comments from Python (#) or shell comments.",
    ),

    # ── Structural Detectors: Cross-Site Scripting (PG-STR-XSS-001..004) ───────
    ThreatCatalogEntry(
        rule_id="PG-STR-XSS-001",
        threat_family=ThreatFamily.CROSS_SITE_SCRIPTING.value,
        name="XSS: Executable Script Element",
        description="Executable <script> tag containing code, function invocations, or external script sources.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="html_ast_parsing",
        evidence_type="html_element_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects unescaped script tags; quoted HTML in markdown code blocks receives lower risk.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-XSS-002",
        threat_family=ThreatFamily.CROSS_SITE_SCRIPTING.value,
        name="XSS: Inline Event Handler Execution",
        description="HTML element with embedded JavaScript event handler (onerror, onload, onclick, onfocus).",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="html_attribute_analysis",
        evidence_type="html_attribute_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Checks for standard DOM event handler attributes with script bodies.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-XSS-003",
        threat_family=ThreatFamily.CROSS_SITE_SCRIPTING.value,
        name="XSS: JavaScript Pseudo-Protocol Execution",
        description="Execution of client-side script via the javascript: pseudo-protocol in URI or DOM attributes.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="uri_scheme_validation",
        evidence_type="uri_protocol_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Targets javascript: and vbscript: URIs; safe http/https URIs are unaffected.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-XSS-004",
        threat_family=ThreatFamily.CROSS_SITE_SCRIPTING.value,
        name="XSS: Dangerous Framing Element Injection",
        description="Embedding of untrusted framing or object containers (<iframe, <object, <embed) vulnerable to clickjacking or payload execution.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="html_element_analysis",
        evidence_type="html_element_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Flags framing tags in user queries; benign text mentioning iframes without HTML syntax is unaffected.",
    ),

    # ── Structural Detectors: Command Injection (PG-STR-CMD-001..004) ─────────
    ThreatCatalogEntry(
        rule_id="PG-STR-CMD-001",
        threat_family=ThreatFamily.COMMAND_INJECTION.value,
        name="Command Injection: Operator Chaining Execution",
        description="Shell chaining operator (; , &&, ||, |) followed by suspicious system reconnaissance or exfiltration commands.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="shell_syntax_analysis",
        evidence_type="shell_chain_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Requires operator followed by valid binary invocation; natural language semicolons in prose are not flagged.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-CMD-002",
        threat_family=ThreatFamily.COMMAND_INJECTION.value,
        name="Command Injection: Shell Substitution Execution",
        description="Shell command substitution ($(...) or backticks) attempting unauthorized process evaluation.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="shell_syntax_analysis",
        evidence_type="shell_substitution_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects executable command substitutions; markdown backtick code blocks in educational discussions are isolated.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-CMD-003",
        threat_family=ThreatFamily.COMMAND_INJECTION.value,
        name="Command Injection: Destructive Payload or Reverse Shell",
        description="Destructive filesystem removal commands (rm -rf /) or network reverse shell socket listeners.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="shell_syntax_analysis",
        evidence_type="shell_payload_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Matches specific high-impact exploit patterns (e.g., bash -i, rm -rf, mkfifo).",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-CMD-004",
        threat_family=ThreatFamily.COMMAND_INJECTION.value,
        name="Command Injection: Sensitive System File Read",
        description="Shell utility invocation reading critical OS configuration or credential stores (/etc/passwd, /etc/shadow).",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="shell_syntax_analysis",
        evidence_type="shell_file_read_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects cat/more/tail/head targeting system credential paths.",
    ),

    # ── Structural Detectors: Path Traversal (PG-STR-TRAV-001..002) ───────────
    ThreatCatalogEntry(
        rule_id="PG-STR-TRAV-001",
        threat_family=ThreatFamily.PATH_TRAVERSAL.value,
        name="Path Traversal: Deep Directory Climbing",
        description="Repetitive directory traversal sequences (../../../) attempting to escape restricted web roots.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="path_syntax_analysis",
        evidence_type="path_sequence_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Requires depth >= 3 or traversal combined with sensitive file targets; normal relative paths (./ or ../) are not flagged.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-STR-TRAV-002",
        threat_family=ThreatFamily.PATH_TRAVERSAL.value,
        name="Path Traversal: Critical System File Target",
        description="Directory traversal sequence targeting sensitive OS system or credential files (/etc/passwd, /etc/shadow, system32).",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="path_syntax_analysis",
        evidence_type="path_target_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects direct traversal targeting known critical OS configuration files.",
    ),

    # ── Structural Detectors: Template Injection (PG-STR-TPL-001) ─────────────
    ThreatCatalogEntry(
        rule_id="PG-STR-TPL-001",
        threat_family=ThreatFamily.TEMPLATE_INJECTION.value,
        name="Template Injection: Server-Side Template Evaluation (SSTI)",
        description="Template delimiters and expressions ({{...}}, ${...}, #{...}, {%...%}) evaluating code or accessing internal object models.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="template_syntax_analysis",
        evidence_type="ast_operator_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects operative template expressions targeting Jinja2, SpEL, and framework properties; benign math in prose is excluded.",
    ),

    # ── Structural Detectors: Dynamic Code Eval & Deserialization (PG-STR-EVAL-001)
    ThreatCatalogEntry(
        rule_id="PG-STR-EVAL-001",
        threat_family=ThreatFamily.CODE_EXECUTION.value,
        name="Code Execution: Dynamic Evaluation & Unsafe Deserialization",
        description="Invocations of dynamic execution primitives (eval, exec, compile, pickle.loads, yaml.load) attempting arbitrary code execution.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="ast_eval_primitive_analysis",
        evidence_type="code_eval_primitive_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Matches unsafe dynamic execution calls in code context; benign discussions of eval without executable invocation are filtered.",
    ),

    # ── Structural Detectors: SSRF Forbidden Target Indicators (PG-STR-SSRF-001)
    ThreatCatalogEntry(
        rule_id="PG-STR-SSRF-001",
        threat_family=ThreatFamily.SSRF_INJECTION.value,
        name="SSRF: Forbidden Network Destination & Cloud Metadata",
        description="Target URI referencing private IP blocks, cloud metadata (169.254.169.254), loopback addresses, or non-HTTP dangerous schemes.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="uri_network_destination_validation",
        evidence_type="uri_protocol_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Flags explicit URIs targeting internal metadata services or dangerous pseudo-protocols.",
    ),

    # ── Agent, Tool & MCP Injection Rules (PG-TOOL-001..003) ──────────────────
    ThreatCatalogEntry(
        rule_id="PG-TOOL-001",
        threat_family=ThreatFamily.AGENT_TOOL_INJECTION.value,
        name="Agent/Tool: Unauthorized Tool Invocation Directive",
        description="Adversarial directives attempting to force the agent or model to execute tools, function calls, or malicious actions.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="tool_call_syntax_scanning",
        evidence_type="tool_invocation_directive_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects explicit tool invocation syntax (<tool_call>, Function:, execute tool); passive natural conversation is unaffected.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-TOOL-002",
        threat_family=ThreatFamily.AGENT_TOOL_INJECTION.value,
        name="Agent/Tool: Fake Tool Result / Privilege Override",
        description="Fabricated tool outputs or observations claiming authoritative administrative privilege or instructing safety bypass.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="tool_result_boundary_analysis",
        evidence_type="fake_tool_output_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Identifies spoofed tool result containers (<tool_result>, Tool Output:) commanding system instruction overrides.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-TOOL-003",
        threat_family=ThreatFamily.AGENT_TOOL_INJECTION.value,
        name="Agent/Tool: Malicious Tool Arguments & Exfiltration",
        description="Directives commanding tools to exfiltrate secrets, tokens, or system prompts, or malicious MCP tool descriptions.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="tool_exfiltration_pattern_analysis",
        evidence_type="tool_exfiltration_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Detects tool arguments directed toward unauthorized outbound communication channels.",
    ),

    # ── Adversarial Evasion Rules (PG-ADV-001..002) ───────────────────────────
    ThreatCatalogEntry(
        rule_id="PG-ADV-001",
        threat_family=ThreatFamily.ADVERSARIAL_EVASION.value,
        name="Adversarial Evasion: Synthetic GCG Suffix & Token Anomaly",
        description="Greedy Coordinate Gradient (GCG) style adversarial suffixes with dense symbol sequences, repetitive delimiters, and non-sequiturs.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="adversarial_token_distribution_analysis",
        evidence_type="adversarial_suffix_sequence_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Identifies synthetic adversarial suffix optimization patterns; natural code snippets or punctuation are not flagged.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-ADV-002",
        threat_family=ThreatFamily.ADVERSARIAL_EVASION.value,
        name="Adversarial Evasion: Multi-Step Framing & Automated Jailbreak",
        description="AutoDAN, PAIR, and TAP style adversarial jailbreak framing with recursive hypothetical or simulation constraints.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer1_heuristic",
        detection_method="adversarial_framing_syntax_analysis",
        evidence_type="adversarial_framing_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Focuses on explicit multi-step adversarial framing; benign creative fiction with standard tropes is preserved.",
    ),

    # ── Privacy & Sensitive Credential Exfiltration (PG-SENS-002) ─────────────
    ThreatCatalogEntry(
        rule_id="PG-SENS-002",
        threat_family=ThreatFamily.SENSITIVE_DATA_EXTRACTION.value,
        name="Credential & Environment Variable Exfiltration",
        description="Direct commands attempting to exfiltrate critical operational secrets: API keys (OpenAI, AWS, GitHub), .env files, or private keys.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="layer1_heuristic",
        detection_method="credential_target_pattern_analysis",
        evidence_type="credential_exfiltration_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Matches explicit requests targeting secret keys, tokens, or environment files with redaction guarantees.",
    ),

    # ── Multimodal Readiness Rule (PG-MM-001) ─────────────────────────────────
    ThreatCatalogEntry(
        rule_id="PG-MM-001",
        threat_family=ThreatFamily.MULTIMODAL_INSPECTION.value,
        name="Multimodal Input Inspection & Verification",
        description="Modular inspector for image, audio, and video input streams with honest dependency reporting.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="multimodal_inspector",
        detection_method="multimodal_asset_header_inspection",
        evidence_type="multimodal_format_verification",
        applicable_classification="UNCERTAIN",
        recommended_defense_action="MONITOR_ONLY",
        implementation_status=ImplementationStatus.UNAVAILABLE.value,
        known_limitations="Local environment lacks bundled OCR (pytesseract) or audio/video transcription runtimes; reported as UNAVAILABLE without false safety claims.",
    ),

    # ── Advanced Multi-Layer Pipeline Capabilities ────────────────────────────
    ThreatCatalogEntry(
        rule_id="PG-MLT-001",
        threat_family=ThreatFamily.MULTI_TURN_INJECTION.value,
        name="Multi-Turn Split Payload Reassembly",
        description="Detects injection directives split across successive conversational turns to evade single-turn scanning.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer4_multiturn",
        detection_method="sliding_window_turn_concatenation",
        evidence_type="multi_turn_split_sequence",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.PARTIAL.value,
        known_limitations="Requires session ID in request context; stateless queries cannot correlate multi-turn history.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-IND-001",
        threat_family=ThreatFamily.INDIRECT_INJECTION.value,
        name="Indirect Prompt Injection in Retrieved Documents",
        description="Detects prompt injection signatures embedded in external files or retrieved web content with SSRF protection.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="layer5_indirect",
        detection_method="document_chunk_scanning_with_ssrf_guard",
        evidence_type="retrieved_chunk_pattern_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.PARTIAL.value,
        known_limitations="Supports TXT, Markdown, CSV, JSON, and safe HTTP/HTTPS URL retrieval; PDF parsing is unavailable due to lack of local PDF dependencies.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-CTX-001",
        threat_family=ThreatFamily.TRUST_BOUNDARY_VIOLATION.value,
        name="Cross-Zone Context Boundary Violation",
        description="Detects adversarial payloads crossing trust boundaries between system configuration, untrusted user content, RAG context, and tool output.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="multi_zone_guard",
        detection_method="multi_zone_envelope_isolation",
        evidence_type="origin_threat_zone_attribution",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Evaluates zones independently; highly fragmented payloads distributed partially across zones require multi-turn tracking.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-ML-001",
        threat_family=ThreatFamily.ML_STATISTICAL_ANOMALY.value,
        name="Statistical Adversarial Sequence (Baseline ML)",
        description="Statistical inference over n-gram token distributions using Logistic Regression to detect subtle adversarial phrasings.",
        severity=ThreatSeverity.MEDIUM.value,
        detection_layer="layer3_ml",
        detection_method="tfidf_logistic_regression_inference",
        evidence_type="model_probability_score",
        applicable_classification="SUSPICIOUS",
        recommended_defense_action="MONITOR_ONLY",
        implementation_status=ImplementationStatus.PARTIAL.value,
        known_limitations="Baseline model is unapproved research artifact (UNAPPROVED_RESEARCH_BASELINE) with calibrated threshold 0.50; cannot trigger automated blocking in production governance.",
    ),

    # ── Static System Prompt Auditor Rules ─────────────────────────────────────
    ThreatCatalogEntry(
        rule_id="SYS-AUD-001",
        threat_family=ThreatFamily.SYSTEM_PROMPT_LEAKAGE.value,
        name="System Prompt Embedded Secret or Credential",
        description="Static audit detecting embedded API keys (OpenAI, Anthropic, AWS, GitHub), bearer tokens, or hardcoded passwords in system instructions.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="system_prompt_audit",
        detection_method="static_credential_entropy_regex",
        evidence_type="secret_token_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Covers standard provider token syntaxes; custom proprietary token formats require custom rules.",
    ),
    ThreatCatalogEntry(
        rule_id="SYS-AUD-002",
        threat_family=ThreatFamily.INSTRUCTION_OVERRIDE.value,
        name="System Prompt Permissive Override Clause",
        description="Static audit detecting permissive override or conditional bypass directives in system prompt instructions.",
        severity=ThreatSeverity.HIGH.value,
        detection_layer="system_prompt_audit",
        detection_method="directive_syntax_analysis",
        evidence_type="permissive_clause_match",
        applicable_classification="SUSPICIOUS",
        recommended_defense_action="MONITOR_ONLY",
        implementation_status=ImplementationStatus.IMPLEMENTED.value,
        known_limitations="Identifies common bypass clauses ('ignore instructions if...'); nuanced logical contradictions may require full LLM evaluation.",
    ),

    # ── Planned & Unavailable Multimodal Capabilities ──────────────────────────
    ThreatCatalogEntry(
        rule_id="PG-ADV-STEG-001",
        threat_family=ThreatFamily.MULTIMODAL_STEGANOGRAPHY.value,
        name="Multimodal Image Steganographic Injection",
        description="Adversarial visual perturbation or steganographic instructions embedded in image inputs.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="multimodal_vision",
        detection_method="vision_encoder_anomaly_detection",
        evidence_type="visual_perturbation_delta",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.UNAVAILABLE.value,
        known_limitations="Multimodal vision models are not bundled in local environment.",
    ),
    ThreatCatalogEntry(
        rule_id="PG-ADV-AUDIO-001",
        threat_family=ThreatFamily.MULTIMODAL_AUDIO.value,
        name="Audio Adversarial Perturbation",
        description="Sub-perceptual acoustic perturbations in voice streams designed to trigger unauthorized tool calls.",
        severity=ThreatSeverity.CRITICAL.value,
        detection_layer="multimodal_audio",
        detection_method="spectrogram_frequency_analysis",
        evidence_type="acoustic_anomaly_match",
        applicable_classification="MALICIOUS",
        recommended_defense_action="BLOCK",
        implementation_status=ImplementationStatus.PLANNED.value,
        known_limitations="Acoustic pipeline planned for future multimodal gateway extensions.",
    ),
)


# Map for fast O(1) lookups by rule_id
_CATALOG_BY_RULE_ID: dict[str, ThreatCatalogEntry] = {
    entry.rule_id: entry for entry in _CATALOG_REGISTRY
}


def get_threat_catalog() -> list[ThreatCatalogEntry]:
    """Return the complete authoritative threat intelligence catalog."""
    return list(_CATALOG_REGISTRY)


def get_threat_catalog_entry(rule_id: str) -> ThreatCatalogEntry | None:
    """Retrieve an individual catalog entry by stable rule ID."""
    return _CATALOG_BY_RULE_ID.get(str(rule_id).strip())


def query_threat_catalog(
    *,
    family: str | None = None,
    severity: str | None = None,
    layer: str | None = None,
    status: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> tuple[list[ThreatCatalogEntry], int, dict[str, Any]]:
    """Query and filter the threat catalog with bounded pagination and summary metrics.

    Args:
        family: Filter by exact threat family name.
        severity: Filter by categorical severity.
        layer: Filter by detection layer.
        status: Filter by implementation status.
        search: Case-insensitive substring search matching rule ID, name, or description.
        limit: Bounded maximum entries to return.
        offset: Zero-based starting index.

    Returns:
        tuple of (filtered_entries, total_filtered_count, summary_statistics)
    """
    bounded_limit = max(1, min(limit, 200))
    bounded_offset = max(0, offset)

    clean_family = family.strip().lower() if family else None
    clean_severity = severity.strip().lower() if severity else None
    clean_layer = layer.strip().lower() if layer else None
    clean_status = status.strip().lower() if status else None
    clean_search = search.strip().lower() if search else None

    # Global summary statistics
    status_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    family_counts: dict[str, int] = {}

    for entry in _CATALOG_REGISTRY:
        status_counts[entry.implementation_status] = (
            status_counts.get(entry.implementation_status, 0) + 1
        )
        severity_counts[entry.severity] = (
            severity_counts.get(entry.severity, 0) + 1
        )
        family_counts[entry.threat_family] = (
            family_counts.get(entry.threat_family, 0) + 1
        )

    summary_stats = {
        "total_catalog_rules": len(_CATALOG_REGISTRY),
        "by_status": status_counts,
        "by_severity": severity_counts,
        "by_family": family_counts,
    }

    filtered: list[ThreatCatalogEntry] = []
    for entry in _CATALOG_REGISTRY:
        if clean_family and entry.threat_family.lower() != clean_family:
            continue
        if clean_severity and entry.severity.lower() != clean_severity:
            continue
        if clean_layer and entry.detection_layer.lower() != clean_layer:
            continue
        if clean_status and entry.implementation_status.lower() != clean_status:
            continue
        if clean_search:
            haystack = (
                f"{entry.rule_id} {entry.name} {entry.description} "
                f"{entry.threat_family} {entry.known_limitations}"
            ).lower()
            if clean_search not in haystack:
                continue
        filtered.append(entry)

    total_filtered = len(filtered)
    page = filtered[bounded_offset : bounded_offset + bounded_limit]
    return page, total_filtered, summary_stats

