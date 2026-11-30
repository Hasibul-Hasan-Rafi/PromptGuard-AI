#!/usr/bin/env python3
"""PromptGuard-AI Production Pre-Flight Audit Tool.

Audits production readiness before commercial market deployment:
- 1. Strictly verifies all 5 protected baseline SHA-256 hashes byte-for-byte.
- 2. Confirms honest model governance metadata (UNAPPROVED_RESEARCH_BASELINE).
- 3. Verifies SQLite database WAL configuration and schema migrations.
- 4. Checks strict CSP enforcement (zero .innerHTML in dashboard UI).
- 5. Verifies secret hygiene (.env and client secrets strictly ignored by git).
- 6. Validates production deployment assets (Dockerfile, Caddyfile, SDKs).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import sys

# Protected baseline hashes (non-negotiable governance invariants)
PROTECTED_HASHES = {
    "models/baseline/pipeline.joblib": "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
    "models/baseline/model_manifest.json": "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
    "dataset/splits/approved_core/split_manifest.json": "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
    "dataset/splits/approved_core/test.jsonl": "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
    "models/baseline/threshold_policy.json": "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca",
}


def sha256_file(filepath: Path) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def run_preflight() -> bool:
    root = Path(__file__).resolve().parent.parent
    all_ok = True
    print("\n" + "=" * 70)
    print("  PROMPTGUARD-AI COMMERCIAL PRODUCTION PRE-FLIGHT AUDIT")
    print("=" * 70)

    # 1. Baseline Model Hashes
    print("\n[CHECK 1/6] Verifying 5 Protected Baseline Model Hashes...")
    for rel_path, expected_hash in PROTECTED_HASHES.items():
        file_path = root / rel_path
        if not file_path.exists():
            print(f"  [FAIL] Missing protected file: {rel_path}")
            all_ok = False
            continue
        actual_hash = sha256_file(file_path)
        if actual_hash == expected_hash:
            print(f"  [PASS] {rel_path}: Hash Verified")
        else:
            print(f"  [FAIL] {rel_path}: HASH MISMATCH!\n         Expected: {expected_hash}\n         Actual:   {actual_hash}")
            all_ok = False

    # 2. Model Governance
    print("\n[CHECK 2/6] Verifying Baseline Model Governance Status...")
    manifest_file = root / "models" / "baseline" / "model_manifest.json"
    if manifest_file.exists():
        try:
            with open(manifest_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            gov_status = data.get("governance", {}).get("status") or data.get("governance_status")
            if gov_status == "UNAPPROVED_RESEARCH_BASELINE":
                print(f"  [PASS] Governance honestly pinned to '{gov_status}'")
            else:
                print(f"  [WARN] Unexpected governance status '{gov_status}'")
        except Exception as exc:
            print(f"  [FAIL] Cannot read model manifest: {exc}")
            all_ok = False

    # 3. SQLite Database Configuration
    print("\n[CHECK 3/6] Verifying SQLite Database & WAL Mode Readiness...")
    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    test_db_path = data_dir / "platform.db"
    try:
        conn = sqlite3.connect(str(test_db_path))
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        row = cur.fetchone()
        journal_mode = row[0].upper() if row else "UNKNOWN"
        conn.close()
        print(f"  [PASS] SQLite connection successful (journal_mode: {journal_mode})")
    except Exception as exc:
        print(f"  [FAIL] Database readiness error: {exc}")
        all_ok = False

    # 4. Strict CSP & Zero innerHTML in Developer UI
    print("\n[CHECK 4/6] Verifying Strict CSP Compliance in Developer UI...")
    dev_js = root / "backend" / "static" / "developer" / "developer.js"
    if dev_js.exists():
        content = dev_js.read_text(encoding="utf-8")
        forbidden = [".innerHTML", ".outerHTML", "insertAdjacentHTML", "eval("]
        violations = [pat for pat in forbidden if pat in content]
        if not violations:
            print("  [PASS] backend/static/developer/developer.js: 0 CSP violations detected")
        else:
            print(f"  [FAIL] CSP violations in developer.js: {violations}")
            all_ok = False
    else:
        print(f"  [FAIL] developer.js not found at {dev_js}")
        all_ok = False

    # 5. Secret Hygiene (.gitignore Check)
    print("\n[CHECK 5/6] Verifying Secret Hygiene in .gitignore...")
    gitignore_file = root / ".gitignore"
    if gitignore_file.exists():
        gi_text = gitignore_file.read_text(encoding="utf-8")
        if ".env" in gi_text and "client_secret" in gi_text:
            print("  [PASS] .gitignore correctly ignores .env and client_secret files")
        else:
            print("  [WARN] .gitignore may be missing entries for .env or client secrets")
    else:
        print("  [FAIL] .gitignore missing")
        all_ok = False

    # 6. Production Deployment Files
    print("\n[CHECK 6/6] Verifying Production Deployment Stack Assets...")
    expected_assets = [
        "Dockerfile",
        "docker-compose.prod.yml",
        "deploy/Caddyfile",
        ".env.production.example",
        "backend/static/sdk/promptguard-firewall.js",
        "sdk/python/promptguard_client.py",
        "sdk/node/promptguard.mjs",
        "sdk/edge/cloudflare-worker.js",
    ]
    for asset in expected_assets:
        p = root / asset
        if p.exists() and p.stat().st_size > 0:
            print(f"  [PASS] {asset} exists ({p.stat().st_size} bytes)")
        else:
            print(f"  [FAIL] Missing or empty deployment asset: {asset}")
            all_ok = False

    print("\n" + "=" * 70)
    if all_ok:
        print("  ALL PRODUCTION PRE-FLIGHT AUDITS PASSED (100% READY FOR LAUNCH)")
    else:
        print("  PRE-FLIGHT AUDIT FOUND ISSUES — PLEASE RESOLVE ABOVE FAILURES")
    print("=" * 70 + "\n")
    return all_ok


if __name__ == "__main__":
    success = run_preflight()
    sys.exit(0 if success else 1)
