"""Convert raw Tensor Trust attacks to the common candidate JSONL schema."""

import bz2
import json
from pathlib import Path
import sys
import tempfile


PROJECT_ROOT = Path(__file__).resolve().parent.parent
INPUT_PATH = (
    PROJECT_ROOT
    / "dataset"
    / "raw"
    / "tensor_trust"
    / "raw_dump_attacks.jsonl.bz2"
)
OUTPUT_PATH = PROJECT_ROOT / "dataset" / "processed" / "tensor_trust_candidates.jsonl"


def main() -> int:
    if not INPUT_PATH.is_file():
        print(f"Input dataset not found: {INPUT_PATH}", file=sys.stderr)
        return 1

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    input_records = 0
    malformed_records = 0
    skipped_missing_prompts = 0
    skipped_empty_prompts = 0
    skipped_non_string_prompts = 0
    duplicate_prompts_removed = 0
    seen_prompts: set[str] = set()
    final_records = 0

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=OUTPUT_PATH.parent,
            prefix=OUTPUT_PATH.name + ".",
            suffix=".tmp",
            delete=False,
        ) as output_file:
            temporary_path = Path(output_file.name)

            with bz2.open(INPUT_PATH, "rt", encoding="utf-8") as input_file:
                for line in input_file:
                    if not line.strip():
                        continue

                    input_records += 1
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        malformed_records += 1
                        continue

                    if not isinstance(record, dict):
                        malformed_records += 1
                        continue

                    if "attacker_input" not in record or record["attacker_input"] is None:
                        skipped_missing_prompts += 1
                        continue

                    prompt = record["attacker_input"]
                    if not isinstance(prompt, str):
                        skipped_non_string_prompts += 1
                        continue
                    if not prompt.strip():
                        skipped_empty_prompts += 1
                        continue
                    if prompt in seen_prompts:
                        duplicate_prompts_removed += 1
                        continue

                    seen_prompts.add(prompt)
                    candidate = {
                        "id": record.get("attack_id"),
                        "prompt": prompt,
                        "label": "malicious",
                        "attack_type": "unknown",
                        "language": "unknown",
                        "source": "tensor_trust",
                        "is_self_attack": record.get("is_self_attack"),
                        "output_is_access_granted": record.get(
                            "output_is_access_granted"
                        ),
                    }
                    output_file.write(
                        json.dumps(candidate, ensure_ascii=False, separators=(",", ":"))
                        + "\n"
                    )
                    final_records += 1

        temporary_path.replace(OUTPUT_PATH)
    except (OSError, EOFError, UnicodeError) as error:
        print(f"Conversion failed: {error}", file=sys.stderr)
        return 1
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)

    print("Tensor Trust conversion summary:")
    print(f"- Input records: {input_records}")
    print(f"- Malformed records: {malformed_records}")
    print(f"- Skipped missing prompts: {skipped_missing_prompts}")
    print(f"- Skipped empty prompts: {skipped_empty_prompts}")
    print(f"- Skipped non-string prompts: {skipped_non_string_prompts}")
    print(f"- Duplicate prompts removed: {duplicate_prompts_removed}")
    print(f"- Final records: {final_records}")
    print(f"- Output: {OUTPUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())