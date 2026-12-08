"""Layer 4 Enterprise Decision Fusion Configuration."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class FusionConfig:
    """Configuration for the conflict-free Layer 4 Decision Fusion engine and worker."""

    ml_input_stream: str = os.environ.get("NIDPS_ML_PRED_STREAM", "nidps:ml_predictions")
    alert_input_stream: str = os.environ.get("NIDPS_ALERT_STREAM", "nidps:alerts")
    output_stream: str = os.environ.get("NIDPS_FUSED_STREAM", "nidps:fused_decisions")
    xai_stream: str = os.environ.get("NIDPS_XAI_STREAM", "nidps:xai_queue")
    dashboard_channel: str = os.environ.get("NIDPS_DASHBOARD_CHANNEL", "nidps:dashboard")
    consumer_group: str = os.environ.get("NIDPS_FUSION_GROUP", "nidps-fusion-workers")
    alert_consumer_group: str = os.environ.get("NIDPS_FUSION_ALERT_GROUP", "nidps-fusion-alerts")
    consumer_name: str = os.environ.get("NIDPS_FUSION_CONSUMER", "fusion-worker-1")
    batch_size: int = 64
    block_ms: int = 25
    ml_high_conf_threshold: float = 0.85
    allow_auto_drop_on_dual_confirm: bool = False
    dedup_window_s: float = 10.0
    dedup_maxsize: int = 20_000
    publish_benign_to_output: bool = True

    def __post_init__(self) -> None:
        if self.batch_size <= 0:
            raise ValueError("batch_size must be positive.")
        if self.block_ms < 0:
            raise ValueError("block_ms must be non-negative.")
        if not (0.0 <= self.ml_high_conf_threshold <= 1.0):
            raise ValueError("ml_high_conf_threshold must be between 0.0 and 1.0.")
        if self.dedup_window_s <= 0.0:
            raise ValueError("dedup_window_s must be positive.")
        if self.dedup_maxsize <= 0:
            raise ValueError("dedup_maxsize must be positive.")
