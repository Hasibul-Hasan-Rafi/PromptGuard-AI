with open("backend/fastapi_app.py", "r", encoding="utf-8") as f:
    text = f.read()

target1 = """                reason_code=def_reason,
                sanitization_method=def_san_method,
            )"""

replacement1 = """                reason_code=def_reason,
                sanitization_method=def_san_method,
                session_id=str(session_id) if session_id else None,
                canonical_threat_id=pipeline_result.matched_rule_ids[0] if pipeline_result.matched_rule_ids else None,
                attack_family=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                contributing_layers=tuple(getattr(pipeline_result, "contributing_layers", ())),
            )"""

if "\r\n" in text:
    target1 = target1.replace("\n", "\r\n")
    replacement1 = replacement1.replace("\n", "\r\n")

if target1 in text:
    text = text.replace(target1, replacement1)
    with open("backend/fastapi_app.py", "w", encoding="utf-8") as f:
        f.write(text)
    print("Enriched record_event in fastapi_app.py")
else:
    print("target1 not found in fastapi_app.py")

