"""Portable ML-Based NIDPS Pipeline with Role-Aware XAI (LightGBM + Isolation Forest)."""
import sys
from pathlib import Path

_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)

try:
    from .fusion import DecisionFusionEngine, DecisionFusionWorker, FusionConfig
    from .inference import InferenceConfig, MLInferenceWorker
    from .soc_dashboard import (
        DashboardConfig,
        PipelineOrchestrator,
        SIEMStore,
        SafeIPSEnforcer,
        create_app,
    )
    from .xai import AsyncXAIWorker, EnterpriseRoleFormatter, XAIConfig
    from .ingestion import (
        EveIngestor,
        FlowAlertCache,
        IngestionConfig,
        MemoryStreamBroker,
        RedisStreamBroker,
        create_broker,
    )
    from .predictor import NIDPSPipeline, SlidingWindowTracker, preprocess_raw_flows
    from .suricata_layer import (
        SuricataConfig,
        SuricataEngine,
        eve_flow_to_ml_dict,
        extract_suricata_alert,
        parse_eve_line,
    )
except ImportError:
    from fusion import DecisionFusionEngine, DecisionFusionWorker, FusionConfig
    from inference import InferenceConfig, MLInferenceWorker
    from soc_dashboard import (
        DashboardConfig,
        PipelineOrchestrator,
        SIEMStore,
        SafeIPSEnforcer,
        create_app,
    )
    from xai import AsyncXAIWorker, EnterpriseRoleFormatter, XAIConfig
    from ingestion import (
        EveIngestor,
        FlowAlertCache,
        IngestionConfig,
        MemoryStreamBroker,
        RedisStreamBroker,
        create_broker,
    )
    from predictor import NIDPSPipeline, SlidingWindowTracker, preprocess_raw_flows
    from suricata_layer import (
        SuricataConfig,
        SuricataEngine,
        eve_flow_to_ml_dict,
        extract_suricata_alert,
        parse_eve_line,
    )

__all__ = [
    "NIDPSPipeline",
    "SlidingWindowTracker",
    "preprocess_raw_flows",
    "SuricataConfig",
    "SuricataEngine",
    "eve_flow_to_ml_dict",
    "extract_suricata_alert",
    "parse_eve_line",
    "IngestionConfig",
    "FlowAlertCache",
    "RedisStreamBroker",
    "MemoryStreamBroker",
    "create_broker",
    "EveIngestor",
    "InferenceConfig",
    "MLInferenceWorker",
    "FusionConfig",
    "DecisionFusionEngine",
    "DecisionFusionWorker",
    "XAIConfig",
    "EnterpriseRoleFormatter",
    "AsyncXAIWorker",
    "DashboardConfig",
    "SIEMStore",
    "SafeIPSEnforcer",
    "PipelineOrchestrator",
    "create_app",
]
