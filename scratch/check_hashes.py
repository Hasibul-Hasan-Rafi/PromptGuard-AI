import hashlib

files = {
    'models/baseline/pipeline.joblib': '22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94',
    'models/baseline/model_manifest.json': '024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e',
    'dataset/splits/approved_core/split_manifest.json': '46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8',
    'dataset/splits/approved_core/test.jsonl': 'ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb',
    'models/baseline/threshold_policy.json': '91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca'
}

all_ok = True
for path, expected in files.items():
    with open(path, 'rb') as f:
        actual = hashlib.sha256(f.read()).hexdigest()
    match = (actual == expected)
    if not match:
        all_ok = False
        print(f"MISMATCH: {path}\n  Expected: {expected}\n  Actual:   {actual}")
    else:
        print(f"OK: {path} -> {actual[:12]}...")

if all_ok:
    print("\nALL 5 PROTECTED HASHES MATCH 100% BYTE-FOR-BYTE!")
else:
    raise SystemExit("HASH MISMATCH DETECTED!")
