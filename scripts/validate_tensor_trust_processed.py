"""Read-only quality checks for the processed Tensor Trust candidates."""

from collections import Counter
import json
from pathlib import Path
import sys


DATASET_PATH = (
    Path(__file__).resolve().parent.parent
    / "dataset"
    / "processed"
    / "tensor_trust_candidates.jsonl"
)
REQUIRED_FIELDS = ("id", "prompt", "label", "attack_type", "language", "source")
SAMPLE_COUNT = 5
PROMPT_PREVIEW_CHARS = 120
VALUE_PREVIEW_CHARS = 80


def canonical_value(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def distribution_key(record: dict[str, object], field_name: str) -> str:
    if field_name not in record:
        return "<missing>"
    return canonical_value(record[field_name])


def format_distribution(distribution: Counter[str]) -> None:
    if not distribution:
        print("  (no records)")
        return
    for value, count in sorted(distribution.items()):
        print(f"  {value}: {count}")


def safe_sample_value(value: object, max_chars: int) -> object:
    if isinstance(value, str):
        if len(value) > max_chars:
            return value[:max_chars] + "... [truncated]"
        return value

    rendered = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    if len(rendered) > max_chars:
        return rendered[:max_chars] + "... [truncated]"
    return value


def main() -> int:
    if not DATASET_PATH.is_file():
        print(f"Processed dataset not found: {DATASET_PATH}", file=sys.stderr)
        return 1

    total_records = 0
    valid_object_records = 0
    malformed_records = 0
    present_field_counts = Counter[str]()
    missing_value_counts = Counter[str]()
    empty_prompt_count = 0
    non_string_prompt_count = 0
    unique_ids: set[str] = set()
    seen_prompts: set[str] = set()
    duplicate_prompt_count = 0
    distributions = {
        field_name: Counter[str]()
        for field_name in ("label", "attack_type", "language", "source")
    }
    prompt_count = 0
    total_prompt_length = 0
    minimum_prompt_length: int | None = None
    maximum_prompt_length: int | None = None
    samples: list[dict[str, object]] = []

    try:
        with DATASET_PATH.open("r", encoding="utf-8") as dataset:
            for line in dataset:
                if not line.strip():
                    continue

                total_records += 1
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    malformed_records += 1
                    continue

                if not isinstance(record, dict):
                    malformed_records += 1
                    continue

                valid_object_records += 1
                for field_name in REQUIRED_FIELDS:
                    if field_name in record:
                        present_field_counts[field_name] += 1
                    if field_name not in record or record[field_name] is None:
                        missing_value_counts[field_name] += 1

                for field_name, counts in distributions.items():
                    counts[distribution_key(record, field_name)] += 1

                record_id = record.get("id")
                if record_id is not None:
                    unique_ids.add(canonical_value(record_id))

                prompt = record.get("prompt")
                if isinstance(prompt, str):
                    prompt_count += 1
                    prompt_length = len(prompt)
                    total_prompt_length += prompt_length
                    minimum_prompt_length = (
                        prompt_length
                        if minimum_prompt_length is None
                        else min(minimum_prompt_length, prompt_length)
                    )
                    maximum_prompt_length = (
                        prompt_length
                        if maximum_prompt_length is None
                        else max(maximum_prompt_length, prompt_length)
                    )
                    if not prompt.strip():
                        empty_prompt_count += 1
                    if prompt in seen_prompts:
                        duplicate_prompt_count += 1
                    else:
                        seen_prompts.add(prompt)
                elif prompt is not None:
                    non_string_prompt_count += 1

                if len(samples) < SAMPLE_COUNT:
                    samples.append(record)
    except (OSError, UnicodeError) as error:
        print(f"Could not read processed dataset {DATASET_PATH}: {error}", file=sys.stderr)
        return 1

    average_prompt_length = (
        f"{total_prompt_length / prompt_count:.2f}" if prompt_count else "N/A"
    )
    minimum_prompt_length = minimum_prompt_length if minimum_prompt_length is not None else "N/A"
    maximum_prompt_length = maximum_prompt_length if maximum_prompt_length is not None else "N/A"

    print(f"Processed dataset: {DATASET_PATH}")
    print(f"Total records (non-empty JSONL lines): {total_records}")
    print(f"Valid JSON object records: {valid_object_records}")
    print(f"Malformed records: {malformed_records}")
    print("Required fields present in every valid record:")
    for field_name in REQUIRED_FIELDS:
        present = present_field_counts[field_name] == valid_object_records
        print(f"- {field_name}: {'yes' if present else 'no'}")
    print("Missing/null values by required field:")
    for field_name in REQUIRED_FIELDS:
        print(f"- {field_name}: {missing_value_counts[field_name]}")

    print(f"Empty prompt count (blank after trimming): {empty_prompt_count}")
    print(f"Non-string prompt count (excluding missing/null): {non_string_prompt_count}")
    print(f"Unique non-null id count: {len(unique_ids)}")
    print(f"Exact duplicate prompt count (occurrences beyond first): {duplicate_prompt_count}")

    for field_name, counts in distributions.items():
        print(f"{field_name.capitalize()} distribution:")
        format_distribution(counts)

    print("Prompt length in characters (string prompts, including blank strings):")
    print(f"- Minimum: {minimum_prompt_length}")
    print(f"- Maximum: {maximum_prompt_length}")
    print(f"- Average: {average_prompt_length}")

    print(f"Short sample records (maximum {SAMPLE_COUNT}; prompt capped at {PROMPT_PREVIEW_CHARS} characters):")
    if not samples:
        print("  (no valid records)")
    for sample_number, record in enumerate(samples, start=1):
        sample = {
            field_name: record.get(field_name)
            for field_name in REQUIRED_FIELDS
        }
        prompt = sample.get("prompt")
        if isinstance(prompt, str) and len(prompt) > PROMPT_PREVIEW_CHARS:
            sample["prompt"] = prompt[:PROMPT_PREVIEW_CHARS] + "... [truncated]"
        for field_name in REQUIRED_FIELDS:
            value = sample.get(field_name)
            limit = PROMPT_PREVIEW_CHARS + 30 if field_name == "prompt" else VALUE_PREVIEW_CHARS
            sample[field_name] = safe_sample_value(value, limit)
        print(f"- Sample {sample_number}: {json.dumps(sample, ensure_ascii=True)}")

    return 1 if malformed_records else 0


if __name__ == "__main__":
    raise SystemExit(main())