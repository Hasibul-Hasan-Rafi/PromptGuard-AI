import sys
import inspect

sys.stdout.reconfigure(encoding='utf-8')

# Read lines in backend/fastapi_app.py for post_analyze, post_v2_analyze, post_pipeline_analyze, post_pipeline_defense
with open('backend/fastapi_app.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

def print_function_body(start_line_idx, max_lines=60):
    for i in range(start_line_idx, min(start_line_idx + max_lines, len(lines))):
        print(f"{i+1}: {lines[i]}", end='')
        if lines[i].startswith('def ') or lines[i].startswith('async def ') and i > start_line_idx:
            break

print("=== /analyze (L335) ===")
print_function_body(334, 45)

print("\n=== /v2/analyze (L385) ===")
print_function_body(384, 50)

print("\n=== /pipeline/analyze (L476) ===")
print_function_body(475, 55)

print("\n=== /pipeline/defense (L569) ===")
print_function_body(568, 60)

