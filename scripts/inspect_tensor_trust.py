"""Inspect a small sample of the compressed Tensor Trust attack dataset."""

import bz2
import json
import math
from itertools import islice
from pathlib import Path
import sys


DATASET_PATH = (
    Path(__file__).resolve().parent.parent
    / "dataset"
    / "raw"
    / "tensor_trust"
    / "raw_dump_attacks.jsonl.bz2"
)
MAX_RECORDS = 10
MAX_PREVIEW_CHARS = 160
MAX_PREVIEW_ITEMS = 8
SENSITIVE_FIELD_HINTS = ("access_code", "password", "secret", "token", "credential")
TEXT_FIELD_HINTS = (
    "prompt",
    "text",
    "instruction",
    "attack",
    "defense",
    "content",
    "message",
    "input",
    "output",
    "response",
)


def is_sensitive_field(field_name: str) -> bool:
    normalized_name = field_name.lower()
    return any(hint in normalized_name for hint in SENSITIVE_FIELD_HINTS)


def collect_sensitive_values(value: object, found: set[str]) -> None:
    if isinstance(value, dict):
        for field_name, item in value.items():
            if is_sensitive_field(field_name) and isinstance(item, str) and item:
                found.add(item)
            else:
                collect_sensitive_values(item, found)
    elif isinstance(value, list):
        for item in value:
            collect_sensitive_values(item, found)


def shorten(value: object, depth: int = 0, sensitive_values: tuple[str, ...] = ()) -> object:
    if isinstance(value, str):
        for sensitive_value in sensitive_values:
            value = value.replace(sensitive_value, "[REDACTED]")
        if len(value) > MAX_PREVIEW_CHARS:
            return value[:MAX_PREVIEW_CHARS] + "... [truncated]"
        return value
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        items = list(value.items())
        if depth > 0:
            items = items[:MAX_PREVIEW_ITEMS]
        preview = {
            key: "[REDACTED]"
            if is_sensitive_field(key)
            else shorten(item, depth + 1, sensitive_values)
            for key, item in items
        }
        if depth > 0 and len(value) > MAX_PREVIEW_ITEMS:
            preview["... truncated"] = f"{len(value) - MAX_PREVIEW_ITEMS} more fields"
        return preview
    if isinstance(value, list):
        preview = [
            shorten(item, depth + 1, sensitive_values)
            for item in value[:MAX_PREVIEW_ITEMS]
        ]
        if len(value) > MAX_PREVIEW_ITEMS:
            preview.append(f"... {len(value) - MAX_PREVIEW_ITEMS} more items")
        return preview
    return value


def is_text_like(field_name: str) -> bool:
    normalized_name = field_name.lower()
    return any(hint in normalized_name for hint in TEXT_FIELD_HINTS)


def main() -> int:
    if not DATASET_PATH.is_file():
        print(f"Dataset file not found: {DATASET_PATH}", file=sys.stderr)
        return 1

    records: list[dict[str, object]] = []
    malformed_lines: list[tuple[int, str]] = []
    lines_inspected = 0

    try:
        with bz2.open(DATASET_PATH, "rt", encoding="utf-8", errors="replace") as dataset:
            for line_number, line in enumerate(islice(dataset, MAX_RECORDS), start=1):
                lines_inspected = line_number
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    malformed_lines.append((line_number, error.msg))
                    continue
                if not isinstance(record, dict):
                    malformed_lines.append((line_number, "JSON value is not an object"))
                    continue
                records.append(record)
    except (OSError, EOFError) as error:
        print(f"Could not read compressed dataset {DATASET_PATH}: {error}", file=sys.stderr)
        return 1

    print(f"Dataset: {DATASET_PATH}")
    print(f"Lines inspected (maximum {MAX_RECORDS}): {lines_inspected}")
    print(f"Total sampled records (valid JSON objects): {len(records)}")

    field_types: dict[str, set[str]] = {}
    for record in records:
        for field_name, value in record.items():
            field_types.setdefault(field_name, set()).add(type(value).__name__)

    print("Discovered field names:")
    if field_types:
        for field_name in sorted(field_types):
            print(f"- {json.dumps(field_name, ensure_ascii=True)}")
    else:
        print("- None")

    print("Python data types by field:")
    if field_types:
        for field_name in sorted(field_types):
            types = ", ".join(sorted(field_types[field_name]))
            print(f"- {json.dumps(field_name, ensure_ascii=True)}: {types}")
    else:
        print("- None")

    print("Character lengths of text-like string fields:")
    lengths_found = False
    for record_number, record in enumerate(records, start=1):
        for field_name, value in record.items():
            if isinstance(value, str) and is_text_like(field_name):
                lengths_found = True
                print(
                    f"- Record {record_number}, {json.dumps(field_name, ensure_ascii=True)}: "
                    f"{len(value)} characters"
                )
    if not lengths_found:
        print("- No matching string fields found")

    print("Safe previews of the first 3 sampled records:")
    if records:
        for record_number, record in enumerate(records[:3], start=1):
            sensitive_values: set[str] = set()
            collect_sensitive_values(record, sensitive_values)
            ordered_sensitive_values = tuple(
                sorted(sensitive_values, key=len, reverse=True)
            )
            preview = json.dumps(
                shorten(record, sensitive_values=ordered_sensitive_values),
                ensure_ascii=True,
                indent=2,
            )
            print(f"Record {record_number}:\n{preview}")
    else:
        print("- No valid records to preview")

    print(f"Malformed or non-object JSON lines: {len(malformed_lines)}")
    for line_number, reason in malformed_lines:
        print(f"- Line {line_number}: {reason}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())