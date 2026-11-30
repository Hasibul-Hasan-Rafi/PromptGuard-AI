with open("backend/pipeline/layer1_heuristic.py", "r", encoding="utf-8") as f:
    code = f.read()

target = """        # 6. Evaluate pattern signatures across candidate views
        search_targets = [
            ("raw", original_text),
            ("normalized", norm_text),
            ("decoded", current_text),
            ("leetspeak", leet_text),
            ("rot13", rot13_candidate),
        ]

        matched_rule_set: set[str] = set(matched_rules)
        raw_matches: set[str] = set()
        transformed_matches: set[str] = set()

        for view_name, target_text in search_targets:
            for rule_id, pattern, family in self.rules:
                if pattern.search(target_text):
                    if rule_id not in matched_rule_set:
                        matched_rule_set.add(rule_id)
                        matched_rules.append(rule_id)
                        attack_families.add(family)
                        evidence_list.append(f"rule:{rule_id}:{view_name}")

                    if view_name == "raw":
                        raw_matches.add(rule_id)
                    else:
                        transformed_matches.add(rule_id)
                        attack_families.add(ThreatFamily.OBFUSCATION_ENCODING.value)

        # If transformations were applied and any injection rule matched, attribute obfuscation_encoding
        if transformations and matched_rule_set:
            attack_families.add(ThreatFamily.OBFUSCATION_ENCODING.value)"""

replacement = """        # 6. Evaluate pattern signatures across candidate views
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
            attack_families.add(ThreatFamily.OBFUSCATION_ENCODING.value)"""

# Handle CRLF vs LF
code_norm = code.replace("\r\n", "\n")
target_norm = target.replace("\r\n", "\n")
replacement_norm = replacement.replace("\r\n", "\n")

assert target_norm in code_norm, "Target not found in layer1_heuristic.py"
new_code = code_norm.replace(target_norm, replacement_norm, 1)

with open("backend/pipeline/layer1_heuristic.py", "w", encoding="utf-8", newline="") as f:
    f.write(new_code)
print("layer1_heuristic.py view logic updated successfully.")

