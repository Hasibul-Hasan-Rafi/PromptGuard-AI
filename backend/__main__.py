"""Run the offline detector on one value read from standard input."""

import argparse
import json
import sys

from backend.detector import detect_prompt_injection
from backend.result_contract import v2_detection_payload, v2_error_payload


_V2_SERIALIZATION_ERROR_JSON = (
    '{"schema_version":"2","outcome":"ANALYSIS_ERROR",'
    '"error":{"code":"response_serialization_failed"}}'
)


def _write_v2_result(
    result: dict[str, object],
    *,
    exit_code: int,
) -> int:
    try:
        output = json.dumps(result, separators=(",", ":"))
    except Exception:
        output = _V2_SERIALIZATION_ERROR_JSON
        exit_code = 1
    print(output)
    return exit_code


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="python -m backend",
        description="Check text read from standard input for prompt-injection patterns.",
    )
    parser.add_argument("--output-version", choices=("2",))
    args = parser.parse_args()

    try:
        submitted_text = sys.stdin.read()
    except (OSError, UnicodeError):
        if args.output_version == "2":
            return _write_v2_result(
                v2_error_payload("INVALID_INPUT", "input_read_failed"),
                exit_code=2,
            )
        result = {"status": "invalid_input", "matched_rule_ids": []}
        print(json.dumps(result, separators=(",", ":")))
        return 2

    if args.output_version == "2":
        try:
            detection = detect_prompt_injection(submitted_text)
        except Exception:
            return _write_v2_result(
                v2_error_payload("ANALYSIS_ERROR", "analysis_failed"),
                exit_code=1,
            )

        result = v2_detection_payload(detection)
        if result is None:
            return _write_v2_result(
                v2_error_payload("ANALYSIS_ERROR", "invalid_analysis_result"),
                exit_code=1,
            )
        return _write_v2_result(result, exit_code=0)

    detection = detect_prompt_injection(submitted_text)
    result = {
        "status": detection.status,
        "matched_rule_ids": list(detection.matched_rule_ids),
    }
    print(json.dumps(result, separators=(",", ":")))
    return 0 if detection.status != "invalid_input" else 2


if __name__ == "__main__":
    raise SystemExit(main())
