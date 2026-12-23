# Dataset Layout

This directory documents the intended layout for local dataset inputs and
derived data:

- `raw/tensor_trust/`: Original Tensor Trust dataset files.
- `raw/bipia/`: Original BIPIA dataset files.
- `raw/external/`: Other externally sourced datasets in their original form.
- `custom/`: Custom-authored or manually curated examples.
- `processed/`: Cleaned, normalized, or otherwise transformed candidate data.
- `splits/`: Dataset partitions, if and when their use is approved.

Keep source datasets in `raw/` unchanged; place derived versions in `processed/`
and partitioned versions in `splits/`. The layout describes file organization,
not dataset approval or permission to use or redistribute data.

## Local files and version control

At the time of this audit, the working copy contains these local Tensor Trust
payloads:

| Local path | Size | Git status |
| --- | ---: | --- |
| `raw/tensor_trust/raw_dump_attacks.jsonl.bz2` | 98,978,449 bytes | Ignored; not tracked |
| `raw/tensor_trust/prompt_extraction_detection.jsonl` | 160,942 bytes | Ignored; not tracked |
| `processed/tensor_trust_candidates.jsonl` | 199,053,361 bytes | Ignored; not tracked |

The root `.gitignore` excludes `/dataset/raw/`, `/dataset/processed/`,
`/dataset/custom/`, and `/dataset/splits/` by default. The approved-core split
manifest and held-out test split are exceptions: they are version controlled
because CI and governance checks verify their exact SHA-256 digests. Other
split files remain local-only and are not available automatically in a
repository clone. The inventory above describes the audited working copy and
may differ in another environment.

Local presence, a matching checksum, or public availability does not establish
provenance, privacy clearance, label correctness, training/evaluation approval,
or permission to modify or redistribute a dataset. All candidate-source
decisions and unresolved governance questions remain documented in
`../docs/dataset_governance.md` and `../docs/dataset_sources.md`.
