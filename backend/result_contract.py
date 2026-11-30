"""Shared versioned analysis-result contract helpers."""

from typing import Literal

from backend.detector import DetectionResult, _RULES
from backend.pipeline.threat_catalog import get_threat_catalog


_BASE_RULE_IDS = tuple(rule_id for rule_id, _ in _RULES)
_CATALOG_RULE_IDS = tuple(
    entry.rule_id
    for entry in get_threat_catalog()
    if entry.rule_id not in _BASE_RULE_IDS
)
_V2_RULE_IDS = _BASE_RULE_IDS + _CATALOG_RULE_IDS
_V2_RULE_ID_SET = frozenset(_V2_RULE_IDS)
_V2_RULE_ORDER = {rule_id: index for index, rule_id in enumerate(_V2_RULE_IDS)}


def v2_detection_payload(detection: object) -> dict[str, object] | None:
    """Map a valid legacy detector result to its V2 success representation."""

    if type(detection) is not DetectionResult:
        return None

    matched_rule_ids = detection.matched_rule_ids
    if (
        type(detection.status) is not str
        or type(matched_rule_ids) is not tuple
        or any(
            type(rule_id) is not str or rule_id not in _V2_RULE_ID_SET
            for rule_id in matched_rule_ids
        )
        or len(set(matched_rule_ids)) != len(matched_rule_ids)
        or tuple(sorted(matched_rule_ids, key=_V2_RULE_ORDER.__getitem__))
        != matched_rule_ids
    ):
        return None

    if detection.status == "review" and matched_rule_ids:
        outcome = "DETECTED"
    elif detection.status == "no_rule_matched" and not matched_rule_ids:
        outcome = "NO_KNOWN_PATTERN"
    else:
        return None

    return {
        "schema_version": "2",
        "outcome": outcome,
        "evidence": {"matched_rule_ids": list(matched_rule_ids)},
    }


def v2_error_payload(
    outcome: Literal["INVALID_INPUT", "ANALYSIS_ERROR"],
    code: str,
) -> dict[str, object]:
    """Build a stable V2 error envelope without exposing internal details."""

    return {
        "schema_version": "2",
        "outcome": outcome,
        "error": {"code": code},
    }
