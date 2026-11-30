with open("tests/test_phase34_visualizations.py", "r", encoding="utf-8") as f:
    code = f.read()

bad_line = 'pattern = rf\'<section[^>]*id=["\']{p}["\']\''
good_line = 'pattern = r\'<section[^>]*id=["\\\']\' + re.escape(p) + r\'["\\\']\''

updated = code.replace(bad_line, good_line)
with open("tests/test_phase34_visualizations.py", "w", encoding="utf-8") as f:
    f.write(updated)
print("SUCCESS: Fixed regex escaping")

