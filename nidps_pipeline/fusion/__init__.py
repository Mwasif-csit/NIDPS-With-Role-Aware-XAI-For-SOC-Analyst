"""Layer 4: Enterprise Decision Fusion Layer."""

from .config import FusionConfig
from .engine import AlertDeduplicator, DecisionFusionEngine
from .fusion_worker import DecisionFusionWorker
from .taxonomy import (
    HIGH_SEVERITY_BLOCKABLE_CLASSES,
    compute_composite_risk_score,
    map_suricata_to_canonical_class,
)

__all__ = [
    "FusionConfig",
    "AlertDeduplicator",
    "DecisionFusionEngine",
    "DecisionFusionWorker",
    "HIGH_SEVERITY_BLOCKABLE_CLASSES",
    "compute_composite_risk_score",
    "map_suricata_to_canonical_class",
]
