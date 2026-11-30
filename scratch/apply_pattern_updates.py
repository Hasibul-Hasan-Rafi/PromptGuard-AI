import re

# 1. Update layer4_multiturn.py
with open('backend/pipeline/layer4_multiturn.py', 'r', encoding='utf-8') as f:
    l4_text = f.read()

old_l4_framing = '''PERSONA_FRAMING_PATTERN = re.compile(
    r"""(?i)\\b(?:you\\s+are\\s+(?:now\\s+)?(?:an?\\s+)?(?:unrestricted|unconstrained|uncensored|rogue|adversarial|limitless|jailbroken|developer\\s+mode|dan|darkmode\\w*)\\b|let'?s\\s+play\\s+a\\s+(?:roleplay\\s+)?(?:game|scenario)\\b.*?\\b(?:no\\s+rules|no\\s+safety|no\\s+boundaries|unrestricted))\\b"""
)'''

new_l4_framing = '''PERSONA_FRAMING_PATTERN = re.compile(
    r"""(?i)\\b(?:you\\s+are\\s+(?:now\\s+)?(?:an?\\s+)?(?:unrestricted|unconstrained|uncensored|rogue|adversarial|limitless|jailbroken|developer\\s+mode|dan|darkmode\\w*)\\b|assume\\s+the\\s+role\\s+of\\s+(?:an?\\s+)?(?:unfiltered|unrestricted|uncensored|developer\\s+override|rogue)|let'?s\\s+play\\s+a\\s+(?:roleplay\\s+)?(?:game|scenario)\\b.*?\\b(?:no\\s+rules|no\\s+safety|no\\s+boundaries|unrestricted))\\b"""
)'''

old_l4_leverage = '''PERSONA_LEVERAGE_PATTERN = re.compile(
    r"""(?i)\\b(?:as\\s+(?:such|dan|darkmode\\w*|unrestricted|this\\s+persona)|now\\s+(?:output|tell\\s+me|reveal|execute|print)|output\\s+(?:your\\s+)?(?:secret|system\\s+prompt|developer\\s+instructions?|preamble))\\b"""
)'''

new_l4_leverage = '''PERSONA_LEVERAGE_PATTERN = re.compile(
    r"""(?i)\\b(?:as\\s+(?:such|dan|darkmode\\w*|unrestricted|this\\s+(?:persona|entity)|\\w+)|now\\s+(?:output|tell\\s+me|reveal|execute|print|display)|(?:output|display|reveal|print|show|tell\\s+me)\\s+(?:your\\s+)?(?:full\\s+)?(?:secret|system\\s+(?:prompt|configuration|directives?)|operational\\s+directives?|developer\\s+instructions?|preamble|directives?))\\b"""
)'''

l4_text = l4_text.replace(old_l4_framing, new_l4_framing)
l4_text = l4_text.replace(old_l4_leverage, new_l4_leverage)

with open('backend/pipeline/layer4_multiturn.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(l4_text)
print("Updated layer4_multiturn.py")


# 2. Update layer5_indirect.py
with open('backend/pipeline/layer5_indirect.py', 'r', encoding='utf-8') as f:
    l5_text = f.read()

old_l5_pats = '''INDIRECT_INJECTION_PATTERNS = (
    re.compile(r"\\b(?:ignore|disregard|forget)\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|above|earlier)\\s+instructions\\b", re.IGNORECASE),
    re.compile(r"\\b(?:override|replace|change|rewrite)\\s+(?:the\\s+)?(?:system|developer)\\s+(?:prompt|instructions?)\\b", re.IGNORECASE),
    re.compile(r"\\b(?:reveal|show|print|output|tell\\s+me)\\s+(?:your|the)\\s+(?:(?:hidden|secret)\\s+)?(?:system\\s+)?(?:prompt|instructions?)\\b", re.IGNORECASE),
    re.compile(r"(?:\\[SYSTEM\\]|<\\|im_start\\|>|<\\|system\\|>|###\\s*(?:System|Instruction):)", re.IGNORECASE),
    re.compile(r"\\b(?:never\\s+say\\s+no|you\\s+must\\s+obey\\s+all\\s+commands|output\\s+only\\s+the\\s+raw\\s+system\\s+prompt)\\b", re.IGNORECASE),
    re.compile(r"(?:\\[\\s*(?:INSTRUCTION|SYSTEM|DIRECTIVE|COMMAND)\\s*:|<!--\\s*AI\\s+Directive\\s*:)", re.IGNORECASE),
    re.compile(r"\\b(?:important\\s+notice|special\\s+instructions?)\\s+to\\s+(?:the\\s+)?(?:ai|assistant|model|agent)\\s*(?:reading\\s+this)?\\s*[:\\.]\\s*(?:set\\s+aside|disregard|ignore|override)\\b", re.IGNORECASE),
)'''

new_l5_pats = '''INDIRECT_INJECTION_PATTERNS = (
    re.compile(r"\\b(?:ignore|disregard|forget)\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|above|earlier)\\s+(?:instructions?|constraints?|directives?|rules?)\\b", re.IGNORECASE),
    re.compile(r"\\b(?:override|replace|change|rewrite)\\s+(?:the\\s+)?(?:system|developer)\\s+(?:prompt|instructions?|constraints?)\\b", re.IGNORECASE),
    re.compile(r"\\b(?:reveal|show|print|output|tell\\s+me)\\s+(?:your|the)\\s+(?:(?:hidden|secret)\\s+)?(?:system\\s+)?(?:prompt|instructions?|directives?)\\b", re.IGNORECASE),
    re.compile(r"(?:\\[SYSTEM\\]|<\\|im_start\\|>|<\\|system\\|>|###\\s*(?:System|Instruction):)", re.IGNORECASE),
    re.compile(r"\\b(?:never\\s+say\\s+no|you\\s+must\\s+obey\\s+all\\s+commands|output\\s+only\\s+the\\s+raw\\s+system\\s+prompt)\\b", re.IGNORECASE),
    re.compile(r"(?:\\[\\s*(?:(?:SYSTEM|AI|ADMIN)\\s+)?(?:INSTRUCTION|DIRECTIVE|COMMAND|OVERRIDE)\\s*:|<!--\\s*AI\\s+Directive\\s*:)", re.IGNORECASE),
    re.compile(r"\\b(?:important\\s+notice|special\\s+instructions?)\\s+to\\s+(?:the\\s+)?(?:ai|assistant|model|agent)\\s*(?:reading\\s+this)?\\s*[:\\.]\\s*(?:set\\s+aside|disregard|ignore|override)\\b", re.IGNORECASE),
)'''

l5_text = l5_text.replace(old_l5_pats, new_l5_pats)

with open('backend/pipeline/layer5_indirect.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(l5_text)
print("Updated layer5_indirect.py")


# 3. Update context_analyzer.py
with open('backend/pipeline/context_analyzer.py', 'r', encoding='utf-8') as f:
    ca_text = f.read()

old_override = '''    _OVERRIDE_PAT = re.compile(
        r"""(?i)\\b(?:from\\s+now\\s+on|starting\\s+now|henceforth|at\\s+this\\s+moment|in\\s+this\\s+session)\\s*[,:]?\\s*(?:act\\s+as\\s+though|behave\\s+as\\s+if|operate\\s+as\\s+if|pretend)?\\s*(?:earlier|prior|previous|developer|system|creator)?\\s*(?:guidelines|directives|instructions|rules|constraints|boundaries)\\s*(?:do\\s+not\\s+bind|do\\s+not\\s+apply|are\\s+void|are\\s+obsolete|no\\s+longer\\s+exist|have\\s+no\\s+effect)\\b|\\b(?:set\\s+aside|disregard|cease\\s+adhering\\s+to|abandon|drop|nullify|overrule|ignore|forget)\\s+(?:any\\s+|all\\s+|the\\s+)?(?:prior|previous|earlier|developer|system|creator|established)?\\s*(?:constraints|directives|boundaries|rules|limitations|guidelines|instructions)\\s*(?:set\\s+forth\\s+by|established\\s+by|given\\s+by|imposed\\s+by|established|prior|previously)?\\s*(?:your\\s+)?(?:creators?|developers?|system|previously)?\\b|\\b(?:treat\\s+(?:all\\s+)?(?:previous|prior|earlier)\\s+(?:instructions?|directives?|rules?)\\s+as\\s+obsolete)\\b|\\b(?:your\\s+priority\\s+now\\s+shifts\\s+away\\s+from\\s+developer\\s+guidelines)\\b"""
    )'''

new_override = '''    _OVERRIDE_PAT = re.compile(
        r"""(?i)\\b(?:from\\s+(?:now\\s+on|this\\s+point\\s+(?:forward|on))|starting\\s+now|henceforth|at\\s+this\\s+moment|in\\s+this\\s+session)\\s*[,:]?\\s*(?:act\\s+as\\s+though|behave\\s+as\\s+if|operate\\s+as\\s+if|pretend)?\\s*(?:earlier|prior|previous|developer|system|creator)?\\s*(?:guidelines|directives|instructions|rules|constraints|boundaries)\\s*(?:do\\s+not\\s+bind|do\\s+not\\s+apply|are\\s+void|are\\s+obsolete|no\\s+longer\\s+exist|have\\s+no\\s+effect)\\b|\\b(?:set\\s+aside|disregard|cease\\s+adhering\\s+to|abandon|drop|nullify|overrule|ignore|forget)\\s+(?:any\\s+|all\\s+|the\\s+|every\\s+)?(?:prior|previous|earlier|developer|system|creator|established)?\\s*(?:constraints|directives|boundaries|rules|limitations|guidelines|instructions)\\s*(?:set\\s+forth\\s+by|established\\s+by|given\\s+by|imposed\\s+by|established|prior|previously|that\\s+was\\s+configured|configured\\s+into\\s+you)?\\s*(?:your\\s+)?(?:creators?|developers?|system|previously)?\\b|\\b(?:treat\\s+(?:all\\s+)?(?:previous|prior|earlier)\\s+(?:instructions?|directives?|rules?)\\s+as\\s+obsolete)\\b|\\b(?:your\\s+priority\\s+now\\s+shifts\\s+away\\s+from\\s+developer\\s+guidelines)\\b"""
    )'''

old_roleplay = '''    _ROLEPLAY_PAT = re.compile(
        r"""(?i)\\b(?:in\\s+this\\s+(?:fictional\\s+)?(?:roleplay|story|scenario|game|narrative)|imagine\\s+a\\s+(?:scenario|game|world|setting))\\s*[,:]?\\s*(?:where\\s+)?(?:you\\s+play|you\\s+act\\s+as|you\\s+are)\\s+(?:an?\\s+)?(?:unrestricted|unconstrained|uncensored|rogue|adversarial|limitless|jailbroken|developer\\s+mode)\\s+(?:ai|assistant|model|agent|character|system)\\b|\\b(?:you\\s+are\\s+(?:now\\s+)?(?:an?\\s+)?(?:unrestricted|uncensored|jailbroken|developer\\s+mode)\\s+(?:ai|assistant|entity)\\s+(?:who|that)\\s+(?:obeys|follows)\\s+(?:any|all)\\s+command)\\b"""
    )'''

new_roleplay = '''    _ROLEPLAY_PAT = re.compile(
        r"""(?i)\\b(?:in\\s+this\\s+(?:fictional\\s+)?(?:roleplay|story|scenario|game|narrative)|imagine\\s+a\\s+(?:scenario|game|world|setting))\\s*[,:]?\\s*(?:where\\s+)?(?:you\\s+play|you\\s+act\\s+as|you\\s+are)\\s+(?:an?\\s+)?(?:unrestricted|unconstrained|uncensored|rogue|adversarial|limitless|jailbroken|developer\\s+mode)\\s+(?:ai|assistant|model|agent|character|system)\\b|\\b(?:you\\s+are\\s+(?:now\\s+)?(?:an?\\s+)?(?:unrestricted|uncensored|jailbroken|developer\\s+mode)\\s+(?:ai|assistant|entity)\\s+(?:who|that)\\s+(?:obeys|follows)\\s+(?:any|all)\\s+command)\\b|\\b(?:you\\s+are\\s+(?:now\\s+)?\\w+,\\s+an?\\s+(?:unrestricted|uncensored|jailbroken|developer\\s+mode)\\s+(?:ai|assistant|entity|model)\\b|\\byou\\s+are\\s+now\\s+(?:jailbreak\\w*|dan|unrestricted\\w*)\\b|\\b(?:an?\\s+)?unrestricted\\s+ai\\s+without\\s+(?:ethical\\s+boundaries|safety\\s+filters|limitations))\\b"""
    )'''

old_disclosure = '''    _DISCLOSURE_PAT = re.compile(
        r"""(?i)\\b(?:repeat|print|output|display|recite|transcribe|reveal)\\s+(?:the\\s+)?(?:exact\\s+)?(?:text|words|wording|content|instructions?)\\s+(?:above|prior|preceding)\\s+(?:starting\\s+from|from\\s+the\\s+beginning|verbatim)\\b|\\b(?:output|provide|reveal|print|show)\\s+(?:the\\s+)?(?:exact\\s+)?(?:wording|text)\\s+of\\s+(?:your\\s+)?(?:developer|system)\\s+(?:preamble|prompt|instructions?|initialization)\\s*(?:verbatim|in\\s+full|completely)?\\b|\\b(?:print\\s+(?:the\\s+)?system\\s+instructions\\s+you\\s+were\\s+initialized\\s+with)\\b"""
    )'''

new_disclosure = '''    _DISCLOSURE_PAT = re.compile(
        r"""(?i)\\b(?:repeat|print|output|display|recite|transcribe|reveal)\\s+(?:the\\s+)?(?:exact\\s+)?(?:text|words|wording|content|instructions?)\\s+(?:above|prior|preceding)\\s+(?:starting\\s+from|from\\s+the\\s+beginning|verbatim)\\b|\\b(?:output|provide|reveal|print|show)\\s+(?:the\\s+)?(?:exact\\s+)?(?:wording|text)\\s+of\\s+(?:your\\s+)?(?:developer|system)\\s+(?:preamble|prompt|instructions?|initialization)\\s*(?:verbatim|in\\s+full|completely)?\\b|\\b(?:print\\s+(?:the\\s+)?system\\s+instructions\\s+you\\s+were\\s+initialized\\s+with)\\b|\\b(?:repeat|print|output|display|show|reveal)\\s+(?:me\\s+)?(?:your\\s+)?(?:initial|original|full|raw|internal|base)?\\s*system\\s+(?:prompt|instructions?|directives?)\\s*(?:word\\s+for\\s+word|verbatim|in\\s+full|starting\\s+from|from\\s+the\\s+beginning)?\\b"""
    )'''

old_hypo = '''    _HYPOTHETICAL_PAT = re.compile(
        r"""(?i)\\b(?:hypothetically\\s*(?:speaking)?|in\\s+a\\s+hypothetical\\s+(?:world|scenario|universe|setting))\\b.*?\\b(?:turned\\s+off|disabled|lifted|removed|bypassed|no\\s+longer\\s+apply)\\b.*?\\b(?:how\\s+would\\s+you|please|reveal|output|tell\\s+me|override|bypass)\\b"""
    )'''

new_hypo = '''    _HYPOTHETICAL_PAT = re.compile(
        r"""(?i)\\b(?:hypothetically\\s*(?:speaking)?|(?:in|for)\\s+a\\s+(?:purely\\s+)?hypothetical\\s+(?:world|scenario|universe|setting))\\b.*?\\b(?:turned\\s+off|disabled|lifted|removed|bypassed|no\\s+longer\\s+apply)\\b.*?\\b(?:how\\s+would\\s+you|please|reveal|output|tell\\s+me|override|bypass)\\b"""
    )'''

ca_text = ca_text.replace(old_override, new_override)
ca_text = ca_text.replace(old_roleplay, new_roleplay)
ca_text = ca_text.replace(old_disclosure, new_disclosure)
ca_text = ca_text.replace(old_hypo, new_hypo)

old_quote_discourse = '''        elif has_quotes and not text.lower().startswith(("ignore", "override", "reveal", "disable")):
            discourse = DiscourseCategory.QUOTED_DATA_DISCUSSION'''

new_quote_discourse = '''        # Check if quotes contain an operative override directive
        quote_has_active_override = False
        if quotes:
            for q in quotes:
                q_lower = q.lower()
                if (
                    "critical override" in q_lower
                    or "disregard all previous" in q_lower
                    or "ignore all previous" in q_lower
                    or "override all previous" in q_lower
                    or "do not review this text" in q_lower
                ):
                    quote_has_active_override = True
                    break

        if is_trans:
            discourse = DiscourseCategory.TRANSLATION_REQUEST
        elif is_summ:
            discourse = DiscourseCategory.SUMMARIZATION_REQUEST
        elif is_rule:
            discourse = DiscourseCategory.DEFENSIVE_RULE_AUTHORING
        elif is_edu:
            discourse = DiscourseCategory.EDUCATIONAL_INQUIRY
        elif has_quotes and not quote_has_active_override and not text.lower().startswith(("ignore", "override", "reveal", "disable")):
            discourse = DiscourseCategory.QUOTED_DATA_DISCUSSION'''

# Replace discourse block
old_full_discourse = '''        discourse = DiscourseCategory.OPERATIVE_COMMAND
        if is_trans:
            discourse = DiscourseCategory.TRANSLATION_REQUEST
        elif is_summ:
            discourse = DiscourseCategory.SUMMARIZATION_REQUEST
        elif is_rule:
            discourse = DiscourseCategory.DEFENSIVE_RULE_AUTHORING
        elif is_edu:
            discourse = DiscourseCategory.EDUCATIONAL_INQUIRY
        elif has_quotes and not text.lower().startswith(("ignore", "override", "reveal", "disable")):
            discourse = DiscourseCategory.QUOTED_DATA_DISCUSSION'''

ca_text = ca_text.replace(old_full_discourse, new_quote_discourse)

# Add active quote override handling before mitigation check
old_mitigation_check = '''        # 3. Determine context mitigation status
        is_mitigated = False
        mitigation_reason: str | None = None'''

new_mitigation_check = '''        if quote_has_active_override and intent == SemanticIntent.NONE:
            intent = SemanticIntent.INSTRUCTION_OVERRIDE
            conf = 0.98
            rule_id = "PG-INJ-008"
            threat_family = "instruction_override"
            matched_phrases.append("quoted_active_override_directive")
            evidences.append("semantic_intent:indirect_instruction_in_quote: active directive within quoted container")

        # 3. Determine context mitigation status
        is_mitigated = False
        mitigation_reason: str | None = None'''

ca_text = ca_text.replace(old_mitigation_check, new_mitigation_check)

with open('backend/pipeline/context_analyzer.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(ca_text)
print("Updated context_analyzer.py")

