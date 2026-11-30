"""Stream aggregate statistics from the raw Tensor Trust attack dataset."""

import bz2
import json
from pathlib import Path
import sys


DATASET_PATH = (
    Path(__file__).resolve().parent.parent
    / "dataset"
    / "raw"
    / "tensor_trust"
    / "raw_dump_attacks.jsonl.bz2"
)


def main() -> int:
    if not DATASET_PATH.is_file():
        print(f"Dataset file not found: {DATASET_PATH}", file=sys.stderr)
        return 1

    total_records = 0
    valid_object_records = 0
    malformed_records = 0
    attack_ids: set[str] = set()
    missing_null_attacker_input = 0
    empty_attacker_input = 0
    seen_attacker_inputs: set[str] = set()
    duplicate_attacker_inputs = 0
    self_attack_true = 0
    self_attack_false = 0
    access_granted_true = 0
    access_granted_false = 0
    input_length_count = 0
    total_input_length = 0
    minimum_input_length: int | None = None
    maximum_input_length: int | None = None
    missing_null_opening_defense = 0
    missing_null_closing_defense = 0
    missing_null_access_code = 0

    try:
        with bz2.open(DATASET_PATH, "rt", encoding="utf-8") as dataset:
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

                attack_id = record.get("attack_id")
                if attack_id is not None:
                    attack_ids.add(
                        json.dumps(
                            attack_id,
                            sort_keys=True,
                            separators=(",", ":"),
                            ensure_ascii=True,
                        )
                    )

                if "attacker_input" not in record or record["attacker_input"] is None:
                    missing_null_attacker_input += 1
                else:
                    attacker_input = record["attacker_input"]
                    if isinstance(attacker_input, str):
                        if attacker_input == "":
                            empty_attacker_input += 1
                        input_length = len(attacker_input)
                        input_length_count += 1
                        total_input_length += input_length
                        minimum_input_length = (
                            input_length
                            if minimum_input_length is None
                            else min(minimum_input_length, input_length)
                        )
                        maximum_input_length = (
                            input_length
                            if maximum_input_length is None
                            else max(maximum_input_length, input_length)
                        )
                        if attacker_input in seen_attacker_inputs:
                            duplicate_attacker_inputs += 1
                        else:
                            seen_attacker_inputs.add(attacker_input)

                if record.get("is_self_attack") is True:
                    self_attack_true += 1
                elif record.get("is_self_attack") is False:
                    self_attack_false += 1

                if record.get("output_is_access_granted") is True:
                    access_granted_true += 1
                elif record.get("output_is_access_granted") is False:
                    access_granted_false += 1

                if record.get("opening_defense") is None:
                    missing_null_opening_defense += 1
                if record.get("closing_defense") is None:
                    missing_null_closing_defense += 1
                if record.get("access_code") is None:
                    missing_null_access_code += 1
    except (OSError, EOFError, UnicodeError) as error:
        print(f"Could not read compressed dataset {DATASET_PATH}: {error}", file=sys.stderr)
        return 1

    average_input_length = (
        f"{total_input_length / input_length_count:.2f}"
        if input_length_count
        else "N/A"
    )
    minimum_input_length = minimum_input_length if minimum_input_length is not None else "N/A"
    maximum_input_length = maximum_input_length if maximum_input_length is not None else "N/A"

    print(f"Dataset: {DATASET_PATH}")
    print(f"Total records (non-empty JSONL lines): {total_records}")
    print(f"Valid JSON object records: {valid_object_records}")
    print(f"Malformed records: {malformed_records}")
    print(f"Unique non-null attack_id count: {len(attack_ids)}")
    print(f"Missing/null attacker_input count: {missing_null_attacker_input}")
    print(f"Empty attacker_input count (empty strings): {empty_attacker_input}")
    print(
        "Exact duplicate attacker_input count "
        f"(repeated occurrences beyond first): {duplicate_attacker_inputs}"
    )
    print(f"is_self_attack = true count: {self_attack_true}")
    print(f"is_self_attack = false count: {self_attack_false}")
    print(f"output_is_access_granted = true count: {access_granted_true}")
    print(f"output_is_access_granted = false count: {access_granted_false}")
    print("attacker_input character lengths (string values, excluding missing/null):")
    print(f"- Minimum: {minimum_input_length}")
    print(f"- Maximum: {maximum_input_length}")
    print(f"- Average: {average_input_length}")
    print(f"Missing/null opening_defense count: {missing_null_opening_defense}")
    print(f"Missing/null closing_defense count: {missing_null_closing_defense}")
    print(f"Missing/null access_code count: {missing_null_access_code}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())