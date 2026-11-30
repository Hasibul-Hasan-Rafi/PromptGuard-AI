"""Download the pinned Tensor Trust v2 raw attack dataset."""

from pathlib import Path
import shutil
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


DATASET_URL = (
    "https://raw.githubusercontent.com/HumanCompatibleAI/tensor-trust-data/"
    "1235fde3d96a2df76e861af3ba308e5d3fba2fff/"
    "raw-data/v2/raw_dump_attacks.jsonl.bz2"
)
OUTPUT_PATH = (
    Path(__file__).resolve().parent.parent
    / "dataset"
    / "raw"
    / "tensor_trust"
    / "raw_dump_attacks.jsonl.bz2"
)
PARTIAL_PATH = OUTPUT_PATH.with_name(OUTPUT_PATH.name + ".part")


def main() -> int:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    request = Request(DATASET_URL, headers={"User-Agent": "PromptGuard-AI/1.0"})

    try:
        with urlopen(request, timeout=60) as response:
            with PARTIAL_PATH.open("wb") as output_file:
                shutil.copyfileobj(response, output_file)
        PARTIAL_PATH.replace(OUTPUT_PATH)
    except HTTPError as error:
        print(f"HTTP error downloading Tensor Trust data: {error}", file=sys.stderr)
        return 1
    except (URLError, OSError) as error:
        print(f"Error downloading Tensor Trust data: {error}", file=sys.stderr)
        return 1
    finally:
        PARTIAL_PATH.unlink(missing_ok=True)

    print(f"Saved: {OUTPUT_PATH}")
    print(f"Size: {OUTPUT_PATH.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())