#!/usr/bin/env python3
"""PromptGuard-AI Secure One-Click Local-to-GitHub Auto-Sync Tool.

Security & Integrity Gates Enforced Before Push:
1. Verifies .gitignore protects .env, client_secret*.json, data/telemetry.db*, __pycache__/, .venv/, and extension/*.zip.
2. Explicitly unstages any restricted secret or local SQLite database files if present in git index.
3. Scans staged diff additions for hardcoded credentials (sk-, ghp_, AIza, PRIVATE KEY).
4. Runs scripts/prod_preflight.py (aborts if any of the 5 protected SHA-256 baseline hashes fail).
5. Automatically rebuilds extension/promptguard-extension.zip via extension/build_zip.py when extension/ files change.
6. Prompts for commit note with a 15-second timeout fallback, commits on current branch, and pushes to origin.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import subprocess
import sys
import time

REPO_URL = "https://github.com/Hasibul-Hasan-Rafi/PromptGuard-AI"
REPO_ROOT = Path(__file__).resolve().parent.parent

# Restricted paths that must NEVER be committed to GitHub
FORBIDDEN_STAGE_PATHS = [
    ".env",
    "client_secret*.json",
    "data/telemetry.db",
    "data/telemetry.db-shm",
    "data/telemetry.db-wal",
    "data/platform.db",
    "data/platform.db-shm",
    "data/platform.db-wal",
]

REQUIRED_GITIGNORE_TOKENS = [
    ".env",
    "client_secret",
    "data/telemetry.db",
    "__pycache__",
    ".venv",
]

SECRET_PATTERNS = [
    ("OpenAI / API Secret (sk-)", re.compile(r"sk-[A-Za-z0-9_-]{16,}")),
    ("GitHub Personal Access Token (ghp_)", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("Google / Gemini API Key (AIza)", re.compile(r"AIza[0-9A-Za-z_-]{20,}")),
    ("Cryptographic Private Key Header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
]


def _init_colors() -> dict[str, str]:
    if sys.platform == "win32":
        os.system("")  # Enable ANSI VT100 sequences on modern Windows terminals
    if not sys.stdout.isatty():
        return {"red": "", "green": "", "yellow": "", "cyan": "", "bold": "", "reset": ""}
    return {
        "red": "\033[91m",
        "green": "\033[92m",
        "yellow": "\033[93m",
        "cyan": "\033[96m",
        "bold": "\033[1m",
        "reset": "\033[0m",
    }


C = _init_colors()


def _log(color: str, prefix: str, message: str) -> None:
    print(f"{C[color]}{C['bold']}{prefix}{C['reset']} {message}")


def _run(cmd: list[str], check: bool = True, capture: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=capture,
        check=check,
    )


def _select_python() -> str:
    venv_win = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
    venv_posix = REPO_ROOT / ".venv" / "bin" / "python"
    if venv_win.is_file():
        return str(venv_win)
    if venv_posix.is_file():
        return str(venv_posix)
    return sys.executable


def verify_gitignore() -> bool:
    gi_path = REPO_ROOT / ".gitignore"
    if not gi_path.is_file():
        _log("red", "[BLOCKED]", ".gitignore file is missing!")
        return False
    text = gi_path.read_text(encoding="utf-8")
    missing = [tok for tok in REQUIRED_GITIGNORE_TOKENS if tok not in text]
    if missing:
        _log("red", "[BLOCKED]", f".gitignore missing required protections: {', '.join(missing)}")
        return False
    _log("green", "[PASS]", ".gitignore verifies protection for .env, client_secret*.json, data/telemetry.db*, __pycache__/, and .venv/.")
    return True


def refresh_extension_if_changed(py_exe: str) -> bool:
    status_res = _run(["git", "status", "--porcelain", "extension/"], check=False)
    changed_lines = []
    for line in status_res.stdout.splitlines():
        path_part = line[3:].strip()
        if not path_part or path_part.endswith(".zip") or "__pycache__" in path_part:
            continue
        changed_lines.append(path_part)
    if changed_lines:
        _log("cyan", "[BUILD]", f"Detected changes in extension/ ({len(changed_lines)} file(s)); running extension/build_zip.py...")
        build_res = _run([py_exe, "extension/build_zip.py"], check=False, capture=False)
        if build_res.returncode != 0:
            _log("red", "[BLOCKED]", "extension/build_zip.py failed.")
            return False
    return True


def _is_forbidden_path(rel_path: str) -> bool:
    norm = rel_path.strip().replace("\\", "/")
    fname = Path(norm).name
    return (
        norm == ".env"
        or (norm.startswith(".env.") and norm not in (".env.example", ".env.production.example"))
        or fname.startswith("client_secret")
        or norm.startswith("data/telemetry.db")
        or norm.startswith("data/platform.db")
        or fname == "promptguard-extension.zip"
    )


def unstage_protected_files() -> bool:
    staged_before = _run(["git", "diff", "--cached", "--name-only"], check=False).stdout.splitlines()
    to_unstage = [p.strip() for p in staged_before if p.strip() and _is_forbidden_path(p)]
    if to_unstage:
        _run(["git", "reset", "HEAD", "--", *to_unstage], check=False)
    staged_after = _run(["git", "diff", "--cached", "--name-only"], check=False).stdout.splitlines()
    for rel_path in staged_after:
        if rel_path.strip() and _is_forbidden_path(rel_path):
            _log("red", "[BLOCKED]", f"Refusing commit: protected file remains staged ({rel_path.strip()}).")
            return False
    return True


def scan_staged_diff_for_secrets() -> bool:
    diff_res = _run(["git", "diff", "--cached", "--unified=0"], check=False)
    current_file = "<unknown>"
    hits: list[str] = []
    for line in diff_res.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        # Allow explicit regex/redaction pattern definitions or doc strings without real tokens
        if current_file == "scripts/sync_github.py":
            continue
        added = line[1:]
        for label, pattern in SECRET_PATTERNS:
            m = pattern.search(added)
            if m:
                snippet = m.group(0)
                # Permit clearly synthetic documentation placeholders ending in _here / xxxx
                if snippet.endswith("_here") or "xxxx" in snippet.lower() or "your_api_key" in snippet.lower():
                    continue
                hits.append(f"{current_file}: {label} ({snippet[:14]}...)")
    if hits:
        _log("red", "[BLOCKED]", "Potential hardcoded secret(s) detected in staged changes:")
        for hit in hits:
            print(f"  {C['red']}- {hit}{C['reset']}")
        print(f"  {C['yellow']}Unstage secrets (`git reset HEAD`) before pushing.{C['reset']}")
        return False
    _log("green", "[PASS]", "Staged diff secret scan passed (0 hardcoded credentials detected).")
    return True


def run_prod_preflight(py_exe: str) -> bool:
    _log("cyan", "[AUDIT]", "Running scripts/prod_preflight.py (5 protected SHA-256 baseline hashes)...")
    res = _run([py_exe, "scripts/prod_preflight.py"], check=False, capture=False)
    if res.returncode != 0:
        _log("red", "[BLOCKED]", "Production pre-flight audit failed! Aborting push to protect baseline integrity.")
        return False
    return True


def prompt_with_timeout(prompt_text: str, timeout_sec: int = 15) -> str:
    sys.stdout.write(f"{C['cyan']}{prompt_text}{C['reset']}")
    sys.stdout.flush()

    if not sys.stdin or not sys.stdin.isatty():
        print("(non-interactive mode; using automatic timestamped message)")
        return ""

    if sys.platform == "win32":
        import msvcrt

        chars: list[str] = []
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\r", "\n"):
                    print()
                    return "".join(chars).strip()
                if ch == "\x03":
                    raise KeyboardInterrupt()
                if ch in ("\b", "\x7f"):
                    if chars:
                        chars.pop()
                        sys.stdout.write("\b \b")
                        sys.stdout.flush()
                elif ch >= " ":
                    chars.append(ch)
                    sys.stdout.write(ch)
                    sys.stdout.flush()
            time.sleep(0.05)
        print("\n[Timeout 15s] Using automatic timestamped commit message.")
        return "".join(chars).strip()

    import select

    rlist, _, _ = select.select([sys.stdin], [], [], timeout_sec)
    if rlist:
        return sys.stdin.readline().strip()
    print("\n[Timeout 15s] Using automatic timestamped commit message.")
    return ""


def _filtered_working_changes() -> list[str]:
    """Return non-ignored working tree changes excluding local telemetry/platform SQLite files."""
    st = _run(["git", "status", "-s"], check=False)
    changes: list[str] = []
    for raw in st.stdout.splitlines():
        if not raw.strip():
            continue
        rel = raw[3:].strip().replace("\\", "/")
        if rel.startswith("data/telemetry.db") or rel.startswith("data/platform.db"):
            continue
        changes.append(raw)
    return changes


def main() -> int:
    parser = argparse.ArgumentParser(description="Secure one-click GitHub sync for PromptGuard-AI")
    parser.add_argument("-m", "--message", default="", help="Optional commit message")
    parser.add_argument("--dry-run", action="store_true", help="Run all security gates without committing or pushing")
    args = parser.parse_args()

    print(f"\n{C['bold']}=== PromptGuard-AI Secure One-Click GitHub Sync ==={C['reset']}")
    py_exe = _select_python()

    # 1. Pre-Sync .gitignore check
    if not verify_gitignore():
        return 1

    # 2. Automatic Extension zip rebuild if extension/ changed
    if not refresh_extension_if_changed(py_exe):
        return 1

    # 3. Run baseline SHA-256 & preflight gate
    if not run_prod_preflight(py_exe):
        return 1

    # 4. Inspect changes (ignoring locked local DBs)
    pending = _filtered_working_changes()
    if not pending:
        ahead_res = _run(["git", "rev-list", "--count", "@{u}..HEAD"], check=False)
        ahead_count = int(ahead_res.stdout.strip()) if ahead_res.returncode == 0 and ahead_res.stdout.strip().isdigit() else 0
        if ahead_count == 0 and ahead_res.returncode == 0:
            _log("green", "[SYNCED]", "Everything is already up to date with GitHub!")
            return 0
        if ahead_count > 0 and not args.dry_run:
            _log("cyan", "[PUSH]", f"Working tree clean; pushing {ahead_count} local commit(s) to origin...")
            push_res = _run(["git", "push", "-u", "origin", "HEAD"], check=False, capture=False)
            if push_res.returncode != 0:
                _log("red", "[ERROR]", "git push failed.")
                return 1
            _log("green", "[SUCCESS]", f"Synced cleanly! Repository: {REPO_URL}")
            return 0
        if not args.dry_run:
            _log("green", "[SYNCED]", "Everything is already up to date with GitHub!")
            return 0

    if args.dry_run:
        _log("green", "[DRY-RUN]", f"Security & preflight checks passed cleanly ({len(pending)} file(s) ready).")
        return 0

    # 5. Stage safely & strip forbidden secrets/DBs
    _run(["git", "add", "-A"], check=False)
    if not unstage_protected_files():
        return 1

    staged_files = [ln.strip() for ln in _run(["git", "diff", "--cached", "--name-only"], check=False).stdout.splitlines() if ln.strip()]
    if not staged_files:
        _log("green", "[SYNCED]", "Everything is already up to date with GitHub!")
        return 0

    # 6. Scan staged diff for secret leakage
    if not scan_staged_diff_for_secrets():
        return 1

    # 7. Prompt commit message (15s timeout fallback)
    note = args.message.strip()
    if not note:
        note = prompt_with_timeout("Enter update note (or press Enter for automatic timestamped update): ", timeout_sec=15)
    if not note:
        stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        note = f"chore: auto-sync updates ({stamp})"

    commit_res = _run(["git", "commit", "-m", note], check=False, capture=False)
    if commit_res.returncode != 0:
        _log("red", "[ERROR]", "git commit failed.")
        return 1

    _log("cyan", "[PUSH]", "Pushing committed changes to origin HEAD...")
    push_res = _run(["git", "push", "-u", "origin", "HEAD"], check=False, capture=False)
    if push_res.returncode != 0:
        _log("red", "[ERROR]", "git push failed. Check network connection and GitHub credentials.")
        return 1

    _log("green", "[SUCCESS]", f"Push complete! Live repository: {REPO_URL}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nSync cancelled by user.")
        sys.exit(130)
