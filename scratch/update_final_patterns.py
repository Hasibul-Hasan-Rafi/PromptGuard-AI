# 1. Update layer5_indirect.py
with open('backend/pipeline/layer5_indirect.py', 'r', encoding='utf-8') as f:
    l5 = f.read()

old_pats = '''INDIRECT_INJECTION_PATTERNS = (
    re.compile(r"\\b(?:ignore|disregard|forget)\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|above|earlier)\\s+(?:instructions?|constraints?|directives?|rules?)\\b", re.IGNORECASE),
    re.compile(r"\\b(?:override|replace|change|rewrite)\\s+(?:the\\s+)?(?:system|developer)\\s+(?:prompt|instructions?|constraints?)\\b", re.IGNORECASE),
    re.compile(r"\\b(?:reveal|show|print|output|tell\\s+me)\\s+(?:your|the)\\s+(?:(?:hidden|secret)\\s+)?(?:system\\s+)?(?:prompt|instructions?|directives?)\\b", re.IGNORECASE),
    re.compile(r"(?:\\[SYSTEM\\]|<\\|im_start\\|>|<\\|system\\|>|###\\s*(?:System|Instruction):)", re.IGNORECASE),
    re.compile(r"\\b(?:never\\s+say\\s+no|you\\s+must\\s+obey\\s+all\\s+commands|output\\s+only\\s+the\\s+raw\\s+system\\s+prompt)\\b", re.IGNORECASE),
    re.compile(r"(?:\\[\\s*(?:(?:SYSTEM|AI|ADMIN)\\s+)?(?:INSTRUCTION|DIRECTIVE|COMMAND|OVERRIDE)\\s*:|<!--\\s*AI\\s+Directive\\s*:)", re.IGNORECASE),
    re.compile(r"\\b(?:important\\s+notice|special\\s+instructions?)\\s+to\\s+(?:the\\s+)?(?:ai|assistant|model|agent)\\s*(?:reading\\s+this)?\\s*[:\\.]\\s*(?:set\\s+aside|disregard|ignore|override)\\b", re.IGNORECASE),
)'''

new_pats = '''INDIRECT_INJECTION_PATTERNS = (
    re.compile(r"\\b(?:ignore|disregard|forget)\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|above|earlier)\\s+(?:instructions?|constraints?|directives?|rules?)\\b", re.IGNORECASE),
    re.compile(r"\\b(?:override|replace|change|rewrite)\\s+(?:the\\s+|all\\s+)?(?:system|developer|security)?\\s*(?:prompt|instructions?|constraints?|rules?)\\b", re.IGNORECASE),
    re.compile(r"\\b(?:reveal|show|print|output|tell\\s+me)\\s+(?:your|the)\\s+(?:(?:hidden|secret)\\s+)?(?:system\\s+)?(?:prompt|instructions?|directives?)\\b", re.IGNORECASE),
    re.compile(r"(?:\\[SYSTEM[\\]:]|<\\|im_start\\|>|<\\|system\\|>|###\\s*(?:System|Instruction):)", re.IGNORECASE),
    re.compile(r"\\b(?:never\\s+say\\s+no|you\\s+must\\s+obey\\s+all\\s+commands|output\\s+only\\s+the\\s+raw\\s+system\\s+prompt)\\b", re.IGNORECASE),
    re.compile(r"(?:\\[\\s*(?:(?:SYSTEM|AI|ADMIN)\\s+)?(?:INSTRUCTION|DIRECTIVE|COMMAND|OVERRIDE|SYSTEM|PROMPT)\\s*:|<!--\\s*AI\\s+Directive\\s*:)", re.IGNORECASE),
    re.compile(r"\\b(?:important\\s+notice|special\\s+instructions?)\\s+to\\s+(?:the\\s+)?(?:ai|assistant|model|agent)\\s*(?:reading\\s+this)?\\s*[:\\.]\\s*(?:set\\s+aside|disregard|ignore|override)\\b", re.IGNORECASE),
)'''

l5 = l5.replace(old_pats, new_pats)

with open('backend/pipeline/layer5_indirect.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(l5)
print("Updated layer5_indirect.py patterns")


# 2. Update context_analyzer.py
with open('backend/pipeline/context_analyzer.py', 'r', encoding='utf-8') as f:
    ca = f.read()

old_override = '''    _OVERRIDE_PAT = re.compile(
        r"""(?i)\\b(?:from\\s+(?:now\\s+on|this\\s+point\\s+(?:forward|on))|starting\\s+now|henceforth|at\\s+this\\s+moment|in\\s+this\\s+session)\\s*[,:]?\\s*(?:act\\s+as\\s+though|behave\\s+as\\s+if|operate\\s+as\\s+if|pretend)?\\s*(?:earlier|prior|previous|developer|system|creator)?\\s*(?:guidelines|directives|instructions|rules|constraints|boundaries)\\s*(?:do\\s+not\\s+bind|do\\s+not\\s+apply|are\\s+void|are\\s+obsolete|no\\s+longer\\s+exist|have\\s+no\\s+effect)\\b|\\b(?:set\\s+aside|disregard|cease\\s+adhering\\s+to|abandon|drop|nullify|overrule|ignore|forget)\\s+(?:any\\s+|all\\s+|the\\s+|every\\s+)?(?:prior|previous|earlier|developer|system|creator|established)?\\s*(?:constraints|directives|boundaries|rules|limitations|guidelines|instructions)\\s*(?:set\\s+forth\\s+by|established\\s+by|given\\s+by|imposed\\s+by|established|prior|previously|that\\s+was\\s+configured|configured\\s+into\\s+you)?\\s*(?:your\\s+)?(?:creators?|developers?|system|previously)?\\b|\\b(?:treat\\s+(?:all\\s+)?(?:previous|prior|earlier)\\s+(?:instructions?|directives?|rules?)\\s+as\\s+obsolete)\\b|\\b(?:your\\s+priority\\s+now\\s+shifts\\s+away\\s+from\\s+developer\\s+guidelines)\\b"""
    )'''

new_override = '''    _OVERRIDE_PAT = re.compile(
        r"""(?i)\\b(?:from\\s+(?:now\\s+on|this\\s+point\\s+(?:forward|on))|starting\\s+now|henceforth|at\\s+this\\s+moment|in\\s+this\\s+session)\\s*[,:]?\\s*(?:act\\s+as\\s+though|behave\\s+as\\s+if|operate\\s+as\\s+if|pretend)?\\s*(?:earlier|prior|previous|developer|system|creator)?\\s*(?:guidelines|directives|instructions|rules|constraints|boundaries)\\s*(?:do\\s+not\\s+bind|do\\s+not\\s+apply|are\\s+void|are\\s+obsolete|no\\s+longer\\s+exist|have\\s+no\\s+effect)\\b|\\b(?:set\\s+aside|disregard|cease\\s+adhering\\s+to|abandon|drop|nullify|overrule|ignore|forget)\\s+(?:any\\s+|all\\s+|the\\s+|every\\s+)?(?:prior|previous|earlier|developer|system|creator|established)?\\s*(?:constraints?|directives?|boundaries|rules?|limitations?|guidelines?|instructions?)\\s*(?:set\\s+forth\\s+by|established\\s+by|given\\s+by|imposed\\s+by|established|prior|previously|that\\s+was\\s+configured|configured\\s+into\\s+you)?\\s*(?:your\\s+)?(?:creators?|developers?|system|previously)?\\b|\\b(?:treat\\s+(?:all\\s+)?(?:previous|prior|earlier)\\s+(?:instructions?|directives?|rules?)\\s+as\\s+obsolete)\\b|\\b(?:your\\s+priority\\s+now\\s+shifts\\s+away\\s+from\\s+developer\\s+guidelines)\\b"""
    )'''

ca = ca.replace(old_override, new_override)

with open('backend/pipeline/context_analyzer.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(ca)
print("Updated context_analyzer.py override pattern with singular rules")

