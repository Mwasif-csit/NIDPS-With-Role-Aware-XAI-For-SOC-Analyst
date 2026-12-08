"""Layer 5 Enterprise Async Role-Aware XAI Configuration."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Tuple


@dataclass
class XAIConfig:
    """Configuration for the Layer 5 async Role-Aware XAI worker."""

    input_stream: str = os.environ.get("NIDPS_XAI_STREAM", "nidps:xai_queue")
    output_stream: str = os.environ.get("NIDPS_XAI_OUT_STREAM", "nidps:xai_explanations")
    dashboard_channel: str = os.environ.get("NIDPS_DASHBOARD_XAI_CHANNEL", "nidps:dashboard_xai")
    consumer_group: str = os.environ.get("NIDPS_XAI_GROUP", "nidps-xai-workers")
    consumer_name: str = os.environ.get("NIDPS_XAI_CONSUMER", "xai-worker-1")
    batch_size: int = 16
    block_ms: int = 25
    roles: Tuple[str, ...] = ("tier1", "tier2", "tier3")
    skip_benign: bool = True

    def __post_init__(self) -> None:
        if self.batch_size <= 0:
            raise ValueError("batch_size must be positive.")
        if self.block_ms < 0:
            raise ValueError("block_ms must be non-negative.")
        if not self.roles:
            raise ValueError("roles must contain at least one SOC role.")
