import os
import re
import sys

print("=== PROMPTGUARD-AI ARCHITECTURE AND CODE AUDIT ===")

# 1. Inspect index.html
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    html_content = f.read()

urls = re.findall(r'https?://[^\s"\'<>]+', html_content)
print(f"index.html size: {len(html_content)} bytes, lines: {len(html_content.splitlines())}")
print(f"Total external URLs in index.html: {len(urls)}")
domains = set()
for u in urls:
    parts = u.split('/')
    if len(parts) > 2:
        domains.add(parts[2])
print(f"Referenced external domains: {sorted(domains)}")

# 2. Check dependencies in requirements.txt
with open('requirements.txt', 'r', encoding='utf-8') as f:
    reqs = [l.strip() for l in f if l.strip() and not l.startswith('#')]
print(f"\nDeclared dependencies in requirements.txt: {reqs}")

# 3. Check SQLite DB status
db_path = 'data/telemetry.db'
if os.path.exists(db_path):
    import sqlite3
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = [r[0] for r in cur.fetchall()]
    print(f"\nExisting SQLite tables in {db_path}: {tables}")
    for t in tables:
        cur.execute(f"PRAGMA table_info({t});")
        cols = [f"{c[1]} ({c[2]})" for c in cur.fetchall()]
        cur.execute(f"SELECT COUNT(*) FROM {t};")
        cnt = cur.fetchone()[0]
        print(f"  Table '{t}' ({cnt} rows): {cols}")
    conn.close()

# 4. Check Dockerfile and docker-compose.yml
with open('Dockerfile', 'r', encoding='utf-8') as f:
    df_content = f.read()
print(f"\nDockerfile base image: {[l for l in df_content.splitlines() if l.startswith('FROM')]}")
print(f"Dockerfile EXPOSE: {[l for l in df_content.splitlines() if l.startswith('EXPOSE')]}")
print(f"Dockerfile CMD: {[l for l in df_content.splitlines() if l.startswith('CMD')]}")

print("\nAudit completed.")
