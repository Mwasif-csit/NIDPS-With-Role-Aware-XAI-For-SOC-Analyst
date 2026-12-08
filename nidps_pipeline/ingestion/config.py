"""Layer 2 Ingestion & Redis Streams Configuration."""
from __future__ import annotations

import ipaddress
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlsplit

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

if TYPE_CHECKING:
    from nidps_pipeline.config import SURICATA_EVE_PATH
else:
    from config import SURICATA_EVE_PATH


@dataclass
class IngestionConfig:
    """Configuration for Layer 2 stream ingestion, buffering, and flow_id alert caching."""

    redis_url: str = os.environ.get("NIDPS_REDIS_URL", "redis://127.0.0.1:6379/0")
    backend: str = os.environ.get(
        "NIDPS_STREAM_BACKEND",
        "redis" if os.environ.get("NIDPS_ENVIRONMENT", "").strip().lower() == "production" else "auto",
    )  # "auto" | "redis" | "memory"
    flow_stream: str = "nidps:flows"
    alert_stream: str = "nidps:alerts"
    dashboard_channel: str = "nidps:dashboard"
    consumer_group: str = "nidps-ml-workers"
    consumer_name: str = "worker-1"
    stream_maxlen: int = 100_000
    batch_size: int = 64
    block_ms: int = 25
    alert_cache_ttl_s: float = 120.0
    alert_cache_maxsize: int = 50_000
    eve_path: Path = SURICATA_EVE_PATH
    poll_interval_s: float = 0.01

    def __post_init__(self) -> None:
        self.backend = self.backend.lower().strip()
        if self.backend not in {"auto", "redis", "memory"}:
            raise ValueError(f"Unsupported stream backend: {self.backend!r}")
        if os.environ.get("NIDPS_ENVIRONMENT", "").strip().lower() == "production":
            self.validate_production_security()
        if self.stream_maxlen <= 0:
            raise ValueError("stream_maxlen must be positive.")
        if self.batch_size <= 0:
            raise ValueError("batch_size must be positive.")
        if self.alert_cache_ttl_s <= 0:
            raise ValueError("alert_cache_ttl_s must be positive.")
        if self.alert_cache_maxsize <= 0:
            raise ValueError("alert_cache_maxsize must be positive.")
        self.eve_path = Path(self.eve_path)

    def validate_production_security(self) -> None:
        redis_url = urlsplit(self.redis_url)
        if (
            redis_url.scheme not in {"redis", "rediss"}
            or not redis_url.hostname
            or not redis_url.username
            or unquote(redis_url.username).lower() == "default"
            or not redis_url.password
        ):
            raise ValueError(
                "Production NIDPS_REDIS_URL must use a named Redis ACL user and password."
            )
        try:
            local_host = ipaddress.ip_address(redis_url.hostname).is_loopback
        except ValueError:
            local_host = redis_url.hostname.lower() == "localhost"
        if redis_url.scheme == "redis" and not local_host:
            raise ValueError("Remote production Redis connections must use rediss:// TLS.")
