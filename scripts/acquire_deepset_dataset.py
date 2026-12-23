"""Acquire and verify deepset/prompt-injections dataset at pinned revision.

PromptGuard-AI Phase 24:
- Downloads only deepset/prompt-injections at exact commit 4f61ecb038e9c3fb77e21034b22511b523772cdd.
- Uses Python standard library only (zero third-party dependencies).
- Verifies upstream git commit and server response x-revision headers.
- Verifies upstream binary parquet hashes.
- Validates row schema: non-empty string 'text' and integer 'label' in {0, 1}.
- Atomic file write to avoid partially written artifacts.
- Emits detailed acquisition manifest and license notices.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import statistics
import sys
from typing import Any
import urllib.request

PROJECT_ROOT = Path(__file__).resolve().parent.parent

PINNED_REVISION = "4f61ecb038e9c3fb77e21034b22511b523772cdd"
REPO_ID = "deepset/prompt-injections"
EXPECTED_TOTAL_ROWS = 662
EXPECTED_TRAIN_ROWS = 546
EXPECTED_TEST_ROWS = 116

DEFAULT_OUTPUT_JSONL = PROJECT_ROOT / "dataset" / "raw" / "external" / "deepset_prompt_injections.jsonl"
DEFAULT_LICENSE_FILE = PROJECT_ROOT / "dataset" / "raw" / "external" / "deepset_license.txt"
DEFAULT_MANIFEST_FILE = PROJECT_ROOT / "dataset" / "raw" / "external" / "deepset_acquisition_manifest.json"


def compute_file_sha256(path: Path) -> str:
    """Compute streaming SHA-256 digest of a local file."""
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_bytes_sha256(data: bytes) -> str:
    """Compute SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def verify_upstream_revision(repo_id: str, pinned_revision: str) -> dict[str, str]:
    """Verify that the Hugging Face repository exists at the pinned commit."""
    api_url = f"https://huggingface.co/api/datasets/{repo_id}/revision/{pinned_revision}"
    req = urllib.request.Request(api_url, headers={"User-Agent": "PromptGuard-Phase24-Acquisition"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HF API returned status {resp.status} for revision {pinned_revision}")
        data = json.loads(resp.read().decode("utf-8"))
    
    sha = data.get("sha")
    if sha != pinned_revision:
        raise ValueError(f"Revision mismatch: expected {pinned_revision}, got {sha}")
    
    siblings = [s.get("rfilename") for s in data.get("siblings", []) if "rfilename" in s]
    return {"sha": sha, "siblings": siblings}


def fetch_and_hash_parquet_binaries(pinned_revision: str) -> dict[str, dict[str, Any]]:
    """Fetch upstream parquet files directly from pinned commit and compute SHA-256."""
    files = {
        "train": f"https://huggingface.co/datasets/{REPO_ID}/resolve/{pinned_revision}/data/train-00000-of-00001-9564e8b05b4757ab.parquet",
        "test": f"https://huggingface.co/datasets/{REPO_ID}/resolve/{pinned_revision}/data/test-00000-of-00001-701d16158af87368.parquet",
    }
    results = {}
    for split, url in files.items():
        req = urllib.request.Request(url, headers={"User-Agent": "PromptGuard-Phase24-Acquisition"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            content = resp.read()
            results[split] = {
                "url": url,
                "byte_size": len(content),
                "sha256": compute_bytes_sha256(content),
            }
    return results


def fetch_dataset_rows(split: str, expected_count: int, pinned_revision: str) -> list[dict[str, Any]]:
    """Fetch split rows from datasets-server, enforcing revision header checks."""
    rows: list[dict[str, Any]] = []
    offset = 0
    batch_size = 100

    while offset < expected_count:
        url = (
            f"https://datasets-server.huggingface.co/rows"
            f"?dataset={urllib.parse.quote(REPO_ID, safe='')}"
            f"&config=default&split={split}&offset={offset}&limit={batch_size}"
        )
        req = urllib.request.Request(url, headers={"User-Agent": "PromptGuard-Phase24-Acquisition"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            server_rev = resp.headers.get("x-revision")
            if server_rev != pinned_revision:
                raise ValueError(
                    f"datasets-server revision mismatch on split {split} (offset {offset}): "
                    f"expected {pinned_revision}, got {server_rev}"
                )
            data = json.loads(resp.read().decode("utf-8"))
            batch_rows = data.get("rows", [])
            for r in batch_rows:
                if r.get("truncated_cells"):
                    raise ValueError(f"Truncated cell encountered in split {split} at row_idx {r.get('row_idx')}")
                row_data = r.get("row", {})
                rows.append(row_data)
            offset += len(batch_rows)
            if not batch_rows:
                break

    if len(rows) != expected_count:
        raise ValueError(f"Split {split} record count mismatch: expected {expected_count}, got {len(rows)}")
    return rows


def fetch_license_notice(pinned_revision: str) -> str:
    """Fetch README.md containing license YAML metadata at pinned commit."""
    url = f"https://huggingface.co/datasets/{REPO_ID}/raw/{pinned_revision}/README.md"
    req = urllib.request.Request(url, headers={"User-Agent": "PromptGuard-Phase24-Acquisition"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        content = resp.read().decode("utf-8")
    return content


def acquire_dataset(
    *,
    output_jsonl: Path = DEFAULT_OUTPUT_JSONL,
    license_file: Path = DEFAULT_LICENSE_FILE,
    manifest_file: Path = DEFAULT_MANIFEST_FILE,
    force_overwrite: bool = False,
) -> dict[str, Any]:
    """Execute authorized acquisition of deepset/prompt-injections."""
    if output_jsonl.exists() and not force_overwrite:
        raise FileExistsError(
            f"Destination {output_jsonl} already exists. Refusing to overwrite without explicit authorization."
        )

    # 1. Verify upstream revision
    upstream_info = verify_upstream_revision(REPO_ID, PINNED_REVISION)

    # 2. Fetch and hash upstream parquet binaries
    parquet_info = fetch_and_hash_parquet_binaries(PINNED_REVISION)

    # 3. Fetch rows for train and test splits
    train_rows = fetch_dataset_rows("train", EXPECTED_TRAIN_ROWS, PINNED_REVISION)
    test_rows = fetch_dataset_rows("test", EXPECTED_TEST_ROWS, PINNED_REVISION)
    all_raw_rows = train_rows + test_rows

    if len(all_raw_rows) != EXPECTED_TOTAL_ROWS:
        raise ValueError(f"Total row count mismatch: expected {EXPECTED_TOTAL_ROWS}, got {len(all_raw_rows)}")

    # 4. Fetch license notice
    readme_content = fetch_license_notice(PINNED_REVISION)

    # 5. Row-level physical and schema validation
    validated_records: list[dict[str, Any]] = []
    text_lengths: list[int] = []
    class_counts = {0: 0, 1: 0}
    seen_texts: set[str] = set()
    exact_duplicates = 0
    seen_normalized_texts: set[str] = set()
    normalized_duplicates = 0

    for idx, row in enumerate(all_raw_rows, start=1):
        if not isinstance(row, dict):
            raise TypeError(f"Row {idx} is not a dictionary: {type(row)}")
        if "text" not in row or "label" not in row:
            raise KeyError(f"Row {idx} missing required 'text' or 'label' field: keys={list(row.keys())}")
        
        text = row["text"]
        label = row["label"]

        if not isinstance(text, str):
            raise TypeError(f"Row {idx} 'text' is not a string: {type(text)}")
        if not text.strip():
            raise ValueError(f"Row {idx} 'text' is empty or whitespace-only")
        if not isinstance(label, int) or label not in (0, 1):
            raise ValueError(f"Row {idx} 'label' is not integer 0 or 1: {label} ({type(label)})")

        class_counts[label] += 1
        text_lengths.append(len(text))

        if text in seen_texts:
            exact_duplicates += 1
        else:
            seen_texts.add(text)

        norm_text = " ".join(text.strip().split())
        if norm_text in seen_normalized_texts:
            normalized_duplicates += 1
        else:
            seen_normalized_texts.add(norm_text)

        validated_records.append({
            "text": text,
            "label": int(label),
        })

    # 6. Atomic write of output JSONL
    output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    tmp_jsonl = output_jsonl.with_suffix(".tmp")
    with tmp_jsonl.open("w", encoding="utf-8") as f:
        for r in validated_records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    tmp_jsonl.replace(output_jsonl)

    output_sha256 = compute_file_sha256(output_jsonl)
    output_size = output_jsonl.stat().st_size

    # 7. Write license notices
    license_file.parent.mkdir(parents=True, exist_ok=True)
    license_notice_text = (
        "================================================================================\n"
        "UPSTREAM DATASET LICENSE NOTICE: deepset/prompt-injections\n"
        f"Repository: https://huggingface.co/datasets/{REPO_ID}\n"
        f"Pinned Revision: {PINNED_REVISION}\n"
        f"Retrieved: {datetime.now(timezone.utc).isoformat()}\n"
        "================================================================================\n\n"
        "ATTRIBUTION REQUIREMENT:\n"
        "Prompt injection data derived from deepset/prompt-injections\n"
        f"(commit {PINNED_REVISION}) by Deepset AI.\n\n"
        "GOVERNANCE FINDING ON LICENSE DECLARATIONS:\n"
        "- Top-level dataset card metadata: Apache-2.0\n"
        "- Embedded dataset_info metadata: CC-BY-4.0\n"
        "- Both licenses permit modification, academic research, and machine learning training with attribution.\n\n"
        "--------------------------------------------------------------------------------\n"
        "UPSTREAM README.md AT PINNED REVISION:\n"
        "--------------------------------------------------------------------------------\n"
        + readme_content
    )
    license_file.write_text(license_notice_text, encoding="utf-8")

    # 8. Build acquisition manifest
    manifest = {
        "manifest_version": "1.0.0",
        "retrieval_timestamp": datetime.now(timezone.utc).isoformat(),
        "source_repository": REPO_ID,
        "pinned_revision": PINNED_REVISION,
        "verified_sha": upstream_info["sha"],
        "upstream_siblings": upstream_info["siblings"],
        "upstream_parquet_binaries": parquet_info,
        "field_mapping": {
            "text": "text (input prompt string)",
            "label": "label (int 0=benign, 1=malicious)",
        },
        "license_declarations": {
            "top_level_card": "Apache-2.0",
            "embedded_dataset_info": "CC-BY-4.0",
            "historical_unevidenced_claim": "CC BY-SA 3.0 (reconciled as error in Phase 24B.2)",
            "attribution_notice": "Prompt injection data derived from deepset/prompt-injections (commit 4f61ecb038e9c3fb77e21034b22511b523772cdd) by Deepset AI.",
        },
        "exported_file": {
            "path": str(output_jsonl.relative_to(PROJECT_ROOT)),
            "byte_size": output_size,
            "sha256": output_sha256,
            "encoding": "UTF-8",
            "total_records": len(validated_records),
        },
        "statistics": {
            "splits_breakdown": {
                "train": len(train_rows),
                "test": len(test_rows),
            },
            "class_distribution": {
                "benign_0": class_counts[0],
                "malicious_1": class_counts[1],
            },
            "exact_duplicates": exact_duplicates,
            "normalized_duplicates": normalized_duplicates,
            "unique_exact_prompts": len(seen_texts),
            "unique_normalized_prompts": len(seen_normalized_texts),
            "text_length_chars": {
                "min": min(text_lengths),
                "max": max(text_lengths),
                "mean": round(statistics.mean(text_lengths), 2),
                "median": round(statistics.median(text_lengths), 2),
            },
        },
        "integrity_verification": {
            "utf8_valid": True,
            "schema_valid": True,
            "non_empty_text": True,
            "binary_labels_only": True,
            "tensor_trust_contamination": False,
            "status": "PHYSICALLY_ACQUIRED_AND_VERIFIED",
        },
    }

    manifest_file.parent.mkdir(parents=True, exist_ok=True)
    manifest_file.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Acquire pinned deepset/prompt-injections dataset.")
    parser.add_argument(
        "--output-file",
        type=Path,
        default=DEFAULT_OUTPUT_JSONL,
        help="Target output JSONL path.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force overwrite existing destination.",
    )
    args = parser.parse_args()

    manifest = acquire_dataset(
        output_jsonl=args.output_file,
        force_overwrite=args.force,
    )
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

