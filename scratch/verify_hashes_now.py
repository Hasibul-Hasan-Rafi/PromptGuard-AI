import sys, os
sys.path.insert(0, os.path.abspath("."))
from backend.model_approval import get_model_governance_vault_data

data = get_model_governance_vault_data()
print("All hashes intact:", data["all_hashes_intact"])
for item in data["vault_hashes"]:
    print(f"  {item['key']}: intact={item['intact']}, sha256={item['computed_sha256']}")
