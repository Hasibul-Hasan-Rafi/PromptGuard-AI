# Script to prepare and test the updated index.html
from pathlib import Path
import re
from collections import Counter

index_path = Path("backend/templates/index.html")
content = index_path.read_text(encoding="utf-8")
print(f"Original index.html lines: {len(content.splitlines())}, chars: {len(content)}")

