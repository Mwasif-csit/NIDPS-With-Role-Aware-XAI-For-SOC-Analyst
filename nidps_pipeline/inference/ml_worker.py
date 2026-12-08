"""
Layer 3: Real-Time ML Inference Worker.

Consumes normalized flow telemetry from Layer 2 (`nidps:flows` via Redis Streams or
MemoryStreamBroker), runs the pre-loaded `NIDPSPipeline` (Binary LGBM + 4-Class LGBM +
Lateral Rule + Isolation Forest + 60s SlidingWindowTracker), and publishes standardized
prediction envelopes to `nidps:ml_predictions` ready for downstream Decision Fusion / XAI.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from ingestion import EveIngestor, IngestionConfig, StreamBroker, create_broker
from predictor import NIDPSPipeline

from .config import InferenceConfig

logger = logging.getLogger(__name__)


def _parse_epoch_timestamp(ts_val: Any) -> Optional[float]:
    """Convert Suricata ISO-8601 timestamp or numeric epoch into float seconds."""
    if ts_val is None:
        return None
    if isinstance(ts_val, (int, float)):
        return float(ts_val)
    raw = str(ts_val).strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _infer_proto_label(flow_payload: Dict[str, Any]) -> str:
    if int(flow_payload.get("proto_udp", 0) or 0) == 1:
        return "UDP"
    if int(flow_payload.get("proto_icmp", 0) or 0) == 1:
        return "ICMP"
    return "TCP"


class MLInferenceWorker:
    """Consumes Layer 2 flow streams and runs pre-loaded `NIDPSPipeline` inference."""

    def __init__(
        self,
        config: Optional[InferenceConfig] = None,
        ingestion_config: Optional[IngestionConfig] = None,
        broker: Optional[StreamBroker] = None,
        pipeline: Optional[NIDPSPipeline] = None,
    ) -> None:
        self.config = config or InferenceConfig()
        self.ingestion_config = ingestion_config or IngestionConfig()
        self.broker = broker or create_broker(self.ingestion_config)
        self.pipeline = pipeline or NIDPSPipeline(
            enable_xai=self.config.enable_xai,
            enable_window_state=self.config.enable_window_state,
        )
        self.broker.ensure_group(self.config.input_stream, self.config.consumer_group)

        self._lock = threading.Lock()
        self._flows_processed = 0
        self._known_attacks = 0
        self._behavioral_anomalies = 0
        self._benign_flows = 0
        self._errors = 0
        self._total_latency_ms = 0.0
        self._max_latency_ms = 0.0

    def process_flow(self, flow_payload: Dict[str, Any]) -> Dict[str, Any]:
        """Run `NIDPSPipeline` on a single flow payload and return standardized envelope."""
        t0 = time.perf_counter()
        epoch_ts = _parse_epoch_timestamp(flow_payload.get("timestamp"))
        if self.config.enable_window_state:
            ml_result = self.pipeline.predict_stream_flow(flow_payload, timestamp=epoch_ts)
        else:
            ml_result = self.pipeline.predict_flow(flow_payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        verdict = ml_result.get("verdict", "BENIGN")
        with self._lock:
            self._flows_processed += 1
            if verdict == "KNOWN_ATTACK":
                self._known_attacks += 1
            elif verdict == "BEHAVIORAL_ANOMALY":
                self._behavioral_anomalies += 1
            else:
                self._benign_flows += 1
            self._total_latency_ms += elapsed_ms
            if elapsed_ms > self._max_latency_ms:
                self._max_latency_ms = elapsed_ms

        return {
            "flow_id": flow_payload.get("flow_id"),
            "timestamp": flow_payload.get("timestamp"),
            "src_ip": flow_payload.get("src_ip"),
            "dst_ip": flow_payload.get("dst_ip"),
            "src_port": flow_payload.get("src_port"),
            "dst_port": flow_payload.get("dst_port"),
            "proto": _infer_proto_label(flow_payload),
            "inference_ms": round(elapsed_ms, 3),
            "ml_result": ml_result,
            "raw_flow": flow_payload,
        }

    def run_once(self) -> List[Dict[str, Any]]:
        """Read one micro-batch from Layer 2, run inference, publish outputs, and ACK."""
        messages = self.broker.read_batch(
            stream=self.config.input_stream,
            group=self.config.consumer_group,
            consumer=self.config.consumer_name,
            count=self.config.batch_size,
            block_ms=self.config.block_ms,
        )
        if not messages:
            return []

        envelopes: List[Dict[str, Any]] = []
        ack_ids: List[str] = []

        for msg in messages:
            try:
                envelope = self.process_flow(msg.payload)
                verdict = envelope["ml_result"].get("verdict", "BENIGN")
                if self.config.publish_benign or verdict != "BENIGN":
                    self.broker.publish(self.config.output_stream, envelope)
                envelopes.append(envelope)
            except Exception as exc:
                with self._lock:
                    self._errors += 1
                logger.warning("Layer 3 failed on message %s: %s", msg.message_id, exc)
            finally:
                ack_ids.append(msg.message_id)

        if ack_ids:
            self.broker.ack(self.config.input_stream, self.config.consumer_group, ack_ids)
        return envelopes

    def run_forever(self, stop_event: Optional[threading.Event] = None) -> None:
        """Continuously consume Layer 2 flows until `stop_event` is set."""
        stop = stop_event or threading.Event()
        while not stop.is_set():
            self.run_once()

    def metrics(self) -> Dict[str, Any]:
        with self._lock:
            avg_ms = (
                round(self._total_latency_ms / self._flows_processed, 3)
                if self._flows_processed > 0
                else 0.0
            )
            return {
                "flows_processed": self._flows_processed,
                "known_attacks": self._known_attacks,
                "behavioral_anomalies": self._behavioral_anomalies,
                "benign_flows": self._benign_flows,
                "errors": self._errors,
                "avg_latency_ms": avg_ms,
                "max_latency_ms": round(self._max_latency_ms, 3),
                "backend": self.broker.backend_name,
                "input_stream": self.config.input_stream,
                "output_stream": self.config.output_stream,
                "window_state_enabled": self.config.enable_window_state,
                "xai_enabled": self.config.enable_xai,
            }


def _cli_main() -> int:
    parser = argparse.ArgumentParser(description="Layer 3 ML Inference Worker CLI")
    parser.add_argument("--check", action="store_true", help="Verify models, window tracker, and Layer 2 connection")
    parser.add_argument("--run", action="store_true", help="Run continuous ML inference worker")
    parser.add_argument("--replay-eve", type=str, default=None, help="Replay eve.json through Layer 2 -> Layer 3")
    parser.add_argument("--backend", choices=["auto", "redis", "memory"], default=None)
    args = parser.parse_args()

    ing_cfg = IngestionConfig(backend=args.backend) if args.backend else IngestionConfig()
    inf_cfg = InferenceConfig()
    worker = MLInferenceWorker(config=inf_cfg, ingestion_config=ing_cfg)

    try:
        if args.check:
            payload = {
                "status": "ready",
                "metrics": worker.metrics(),
                "broker_health": worker.broker.health(),
                "models_loaded": {
                    "binary_lgbm": worker.pipeline.lgbm_binary is not None,
                    "multiclass_lgbm": worker.pipeline.lgbm_multiclass is not None,
                    "isoforest": worker.pipeline.isoforest is not None,
                },
            }
            print(json.dumps(payload, indent=2))
            return 0

        if args.replay_eve:
            ingestor = EveIngestor(config=ing_cfg, broker=worker.broker)
            ing_metrics = ingestor.ingest_file_once(Path(args.replay_eve))
            results: List[Dict[str, Any]] = []
            while True:
                batch = worker.run_once()
                if not batch:
                    break
                results.extend(batch)
            print(
                json.dumps(
                    {
                        "ingestion": ing_metrics,
                        "inference": worker.metrics(),
                        "sample_predictions": [
                            {
                                "flow_id": r["flow_id"],
                                "verdict": r["ml_result"]["verdict"],
                                "predicted_class": r["ml_result"]["predicted_class"],
                                "inference_ms": r["inference_ms"],
                            }
                            for r in results[:10]
                        ],
                    },
                    indent=2,
                )
            )
            return 0

        if args.run:
            stop_ev = threading.Event()
            print(
                f"Layer 3 MLInferenceWorker running (backend={worker.broker.backend_name}, "
                f"in={inf_cfg.input_stream}, out={inf_cfg.output_stream})"
            )
            try:
                worker.run_forever(stop_event=stop_ev)
            except KeyboardInterrupt:
                stop_ev.set()
            print(json.dumps(worker.metrics(), indent=2))
            return 0

        parser.print_help()
        return 0
    finally:
        worker.broker.close()


if __name__ == "__main__":
    sys.exit(_cli_main())
