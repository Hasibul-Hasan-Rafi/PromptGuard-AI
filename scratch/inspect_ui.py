import re

with open('backend/templates/index.html', encoding='utf-8') as f:
    html = f.read()

panels = re.findall(r'<section[^>]*id=["\'](panel-[^"\']+)["\'][^>]*>(.*?)(?=<section[^>]*id=["\']panel-|</main>)', html, re.DOTALL)
for pid, body in panels:
    headings = re.findall(r'<h[1-4][^>]*>(.*?)</h[1-4]>', body, re.DOTALL)
    clean_h = [' '.join(re.sub(r'<[^>]+>', '', h).split()) for h in headings]
    btns = re.findall(r'<button[^>]*>(.*?)</button>', body, re.DOTALL)
    clean_b = [' '.join(re.sub(r'<[^>]+>', '', b).split()) for b in btns]
    selects = re.findall(r'<select[^>]*id=["\']([^"\']+)["\']', body)
    print(f"=== {pid} ===")
    print("  Headings:", clean_h[:6])
    print("  Buttons:", clean_b[:8])
    print("  Selects:", selects)
