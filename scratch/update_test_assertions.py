with open('tests/test_phase3_semantic_context.py', 'r', encoding='utf-8') as f:
    text = f.read()

text = text.replace(
    'self.assertEqual(l4.details.get("reason"), "no_session_id")',
    'self.assertEqual(l4.details.get("reason"), "no_session_id_provided")'
)

text = text.replace(
    'self.assertIn("unsupported_extension", res.details.get("reason", ""))',
    'self.assertIn("PDF parsing runtime", res.reason)'
)

with open('tests/test_phase3_semantic_context.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print("Updated test_phase3_semantic_context.py assertions")

