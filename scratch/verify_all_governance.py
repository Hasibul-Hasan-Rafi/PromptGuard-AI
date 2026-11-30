import hashlib
import json
import os

EXPECTED = {
    "models/baseline/pipeline.joblib": "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
    "models/baseline/model_manifest.json": "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
    "dataset/splits/approved_core/split_manifest.json": "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
    "dataset/splits/approved_core/test.jsonl": "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
    "models/baseline/threshold_policy.json": "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca",
}

print("=== Checking 5/5 Protected Governance Assets ===")
all_match = True
for rel_path, expected_hash in EXPECTED.items():
    if not os.path.exists(rel_path):
        print(f"MISSING: {rel_path}")
        all_match = False
        continue
    with open(rel_path, "rb") as f:
        actual_hash = hashlib.sha256(f.read()).hexdigest()
    if actual_hash == expected_hash:
        print(f"MATCH (100%): {rel_path} -> {actual_hash[:16]}...")
    else:
        print(f"MISMATCH: {rel_path}\n  expected: {expected_hash}\n  actual:   {actual_hash}")
        all_match = False

print("\nAll protected assets match?", all_match)

# Check model manifest status
with open("models/baseline/model_manifest.json", "r") as f:
    manifest = json.load(f)
print("Model Governance Status:", manifest.get("governance_status"))
print("Model Approval Status:", manifest.get("is_approved"))

# Check threshold policy
with open("models/baseline/threshold_policy.json", "r") as f:
    policy = json.load(f)
print("Threshold Policy Decision Threshold:", policy.get("decision_threshold"))

