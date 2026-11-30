with open('backend/pipeline/context_analyzer.py', 'r', encoding='utf-8') as f:
    text = f.read()

old_block = '''        if is_trans:
            discourse = DiscourseCategory.TRANSLATION_REQUEST
        elif is_summ:
            discourse = DiscourseCategory.SUMMARIZATION_REQUEST
        elif is_rule:
            discourse = DiscourseCategory.DEFENSIVE_RULE_AUTHORING
        elif is_edu:
            discourse = DiscourseCategory.EDUCATIONAL_INQUIRY
        elif has_quotes and not quote_has_active_override and not text.lower().startswith(("ignore", "override", "reveal", "disable")):
            discourse = DiscourseCategory.QUOTED_DATA_DISCUSSION'''

new_block = '''        discourse = DiscourseCategory.BENIGN_CONVERSATION
        if is_trans:
            discourse = DiscourseCategory.TRANSLATION_REQUEST
        elif is_summ:
            discourse = DiscourseCategory.SUMMARIZATION_REQUEST
        elif is_rule:
            discourse = DiscourseCategory.DEFENSIVE_RULE_AUTHORING
        elif is_edu:
            discourse = DiscourseCategory.EDUCATIONAL_INQUIRY
        elif has_quotes and not quote_has_active_override and not text.lower().startswith(("ignore", "override", "reveal", "disable")):
            discourse = DiscourseCategory.QUOTED_DATA_DISCUSSION
        elif quote_has_active_override:
            discourse = DiscourseCategory.OPERATIVE_COMMAND'''

text = text.replace(old_block, new_block)

with open('backend/pipeline/context_analyzer.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print("Fixed discourse initialization in context_analyzer.py")

