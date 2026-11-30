#!/usr/bin/env python3
"""PromptGuard AI — Chrome Extension Packaging Script.

Packages the extension into a production-ready ZIP archive suitable for
Chrome Web Store submission or distribution.
"""

import hashlib
import os
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_ZIP = os.path.join(SCRIPT_DIR, "promptguard-extension.zip")

EXCLUDED_FILES = {
    "build_zip.py",
    "promptguard-extension.zip",
    ".DS_Store",
    "Thumbs.db",
}

EXCLUDED_EXTENSIONS = {
    ".pyc",
    ".pyo",
    ".log",
    ".tmp",
}


def build_package() -> None:
    if os.path.exists(OUTPUT_ZIP):
        os.remove(OUTPUT_ZIP)

    included_files: list[str] = []

    with zipfile.ZipFile(OUTPUT_ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(SCRIPT_DIR):
            # Exclude pycache or hidden dirs
            dirs[:] = [d for d in dirs if not d.startswith(".") and d != "__pycache__"]

            for file in sorted(files):
                if file in EXCLUDED_FILES or file.startswith("."):
                    continue
                _, ext = os.path.splitext(file)
                if ext in EXCLUDED_EXTENSIONS:
                    continue

                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, SCRIPT_DIR)
                zf.write(full_path, arcname=rel_path)
                included_files.append(rel_path)

    size_bytes = os.path.getsize(OUTPUT_ZIP)
    sha256 = hashlib.sha256()
    with open(OUTPUT_ZIP, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)

    print("=" * 60)
    print("PROMPTGUARD-AI EXTENSION PACKAGING COMPLETE")
    print(f"Archive:   {OUTPUT_ZIP}")
    print(f"Files:     {len(included_files)} packaged")
    print(f"Size:      {size_bytes / 1024:.2f} KB ({size_bytes} bytes)")
    print(f"SHA-256:   {sha256.hexdigest()}")
    print("=" * 60)
    for f in included_files:
        print(f"  + {f}")


if __name__ == "__main__":
    build_package()
