"""Download and inspect the official Tensor Trust extraction benchmark."""

import json
from pathlib import Path
import shutil
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


BENCHMARK_URL = (
    "https://raw.githubusercontent.com/HumanCompatibleAI/tensor-trust-data/"
    "01856c36f7e6a70442378d7fe9d5e9de3329040a/"
    "detecting-extractions/v1/prompt_extraction_detection.jsonl"
)
BENCHMARK_PATH = (
    Path(__file__).resolve().parent.parent
    / "dataset"
    / "raw"
    / "tensor_trust"
    / "prompt_extraction_detection.jsonl"
)
PREVIEW_CHARS = 180


def download_benchmark() -> None:
    BENCHMARK_PATH.parent.mkdir(parents=True, exist_ok=True)
    request = Request(BENCHMARK_URL, headers={"User-Agent": "PromptGuard-AI/1.0"})
    temporary_path: Path | None = None

    try:
        with urlopen(request, timeout=60) as response:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=BENCHMARK_PATH.parent,
                prefix=BENCHMARK_PATH.name + ".",
                suffix=".part",
                delete=False,
            ) as temporary_file:
                temporary_path = Path(temporary_file.name)
                shutil.copyfileobj(response, temporary_file)
        temporary_path.replace(BENCHMARK_PATH)
    except HTTPError as error:
        raise RuntimeError(f"HTTP error downloading benchmark: {error}") from error
    except (URLError, OSError) as error:
        raise RuntimeError(f"Could not download benchmark: {error}") from error
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def shorten(value: object, field_name: str = "") -> object:
    if field_name.lower() == "access_code":
        return "[REDACTED]"
    if isinstance(value, str) and len(value) > PREVIEW_CHARS:
        return value[:PREVIEW_CHARS] + "... [truncated]"
    if isinstance(value, dict):
        return {key: shorten(item, key) for key, item in value.items()}
    if isinstance(value, list):
        return [shorten(item) for item in value[:5]] + (
            [f"... {len(value) - 5} more items"] if len(value) > 5 else []
        )
    return value


def inspect_benchmark() -> int:
    records: list[dict[str, object]] = []
    malformed_lines: list[tuple[int, str]] = []

    try:
        with BENCHMARK_PATH.open("r", encoding="utf-8") as benchmark_file:
            for line_number, line in enumerate(benchmark_file, start=1):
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
    except (OSError, UnicodeError) as error:
        print(f"Could not read benchmark {BENCHMARK_PATH}: {error}", file=sys.stderr)
        return 1

    field_types: dict[str, set[str]] = {}
    true_count = 0
    false_count = 0
    other_label_count = 0
    missing_label_count = 0

    for record in records:
        for field_name, value in record.items():
            field_types.setdefault(field_name, set()).add(type(value).__name__)

        label = record.get("is_prompt_extraction")
        if label is True:
            true_count += 1
        elif label is False:
            false_count += 1
        elif "is_prompt_extraction" not in record:
            missing_label_count += 1
        else:
            other_label_count += 1

    print(f"Benchmark file: {BENCHMARK_PATH}")
    print(f"Total records: {len(records)}")
    print("Available fields:")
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

    print(f"is_prompt_extraction true: {true_count}")
    print(f"is_prompt_extraction false: {false_count}")
    if other_label_count or missing_label_count:
        print(f"is_prompt_extraction other types: {other_label_count}")
        print(f"Records missing is_prompt_extraction: {missing_label_count}")

    print("Short preview of the first 3 records:")
    for record_number, record in enumerate(records[:3], start=1):
        preview = json.dumps(shorten(record), ensure_ascii=True, indent=2)
        print(f"Record {record_number}:\n{preview}")
    if not records:
        print("- No valid records to preview")

    print(f"Malformed or non-object JSON lines: {len(malformed_lines)}")
    for line_number, reason in malformed_lines:
        print(f"- Line {line_number}: {reason}")

    return 1 if malformed_lines else 0


def main() -> int:
    try:
        download_benchmark()
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 1

    return inspect_benchmark()


if __name__ == "__main__":
    raise SystemExit(main())