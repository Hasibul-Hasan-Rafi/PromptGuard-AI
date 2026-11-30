import sys
sys.path.insert(0, ".")
from backend.detector import _RULES
from backend.pipeline.threat_catalog import get_threat_catalog

base_rule_ids = tuple(rule_id for rule_id, _ in _RULES)
catalog_rule_ids = tuple(
    entry.rule_id
    for entry in get_threat_catalog()
    if entry.rule_id not in base_rule_ids
)
v2_rule_ids = base_rule_ids + catalog_rule_ids
v2_rule_order = {rid: i for i, rid in enumerate(v2_rule_ids)}

from backend.pipeline.orchestrator import FiveLayerPipeline
from backend.detector import DetectionResult

pipeline = FiveLayerPipeline()
res = pipeline.scan("' OR '1'='1'")
legacy = res.to_legacy_result()

matched = tuple(sorted(legacy.matched_rule_ids, key=v2_rule_order.get))
print("Matched in order:", matched)
print("Is all in v2_rule_ids:", all(r in v2_rule_ids for r in matched))

