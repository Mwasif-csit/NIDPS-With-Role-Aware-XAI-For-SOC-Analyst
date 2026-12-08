"""
Layer 4: Decision Fusion Stream Worker.

Correlates Layer 2 (`nidps:alerts` / `FlowAlertCache`) and Layer 3 (`nidps:ml_predictions`),
produces one unified decision per flow (`nidps:fused_decisions`), and routes non-benign
non-duplicate decisions to Async XAI (`nidps:xai_queue`) and the Dashboard (`nidps:dashboard`).
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from inference import InferenceConfig, MLInferenceWorker
from ingestion import EveIngestor, FlowAlertCache, IngestionConfig, StreamBroker, create_broker

from .config import FusionConfig
from .engine import DecisionFusionEngine

logger = logging.getLogger(__name__)


class DecisionFusionWorker:
    """Consumes Layer 3 ML predictions + Layer 2 Suricata alerts and emits unified verdicts."""

    def __init__(
        self,
        config: Optional[FusionConfig] = None,
        ingestion_config: Optional[IngestionConfig] = None,
        broker: Optional[StreamBroker] = None,
        alert_cache: Optional[FlowAlertCache] = None,
        engine: Optional[DecisionFusionEngine] = None,
    ) -> None:
        self.config = config or FusionConfig()
        self.ingestion_config = ingestion_config or IngestionConfig()
        self.broker = broker or create_broker(self.ingestion_config)
        self.alert_cache = alert_cache or FlowAlertCache(
            ttl_s=self.ingestion_config.alert_cache_ttl_s,
            maxsize=self.ingestion_config.alert_cache_maxsize,
        )
        self.engine = engine or DecisionFusionEngine(self.config)

        self.broker.ensure_group(self.config.ml_input_stream, self.config.consumer_group)
        self.broker.ensure_group(self.config.alert_input_stream, self.config.alert_consumer_group)

        self._lock = threading.Lock()
        self._decisions_total = 0
        self._dual_confirmed = 0
        self._ml_evasion = 0
        self._payload_alerts = 0
        self._zero_day = 0
        self._benign = 0
        self._conflicts_resolved = 0
        self._duplicates_suppressed = 0
        self._errors = 0

    def _drain_alerts(self) -> int:
        """Pull pending Suricata alerts from `nidps:alerts` into `alert_cache`."""
        drained = 0
        while True:
            alert_msgs = self.broker.read_batch(
                stream=self.config.alert_input_stream,
                group=self.config.alert_consumer_group,
                consumer=self.config.consumer_name,
                count=self.config.batch_size,
                block_ms=0,
            )
            if not alert_msgs:
                break
            ack_ids: List[str] = []
            for msg in alert_msgs:
                try:
                    self.alert_cache.put(msg.payload)
                    drained += 1
                except Exception as exc:
                    logger.warning("Failed caching alert %s: %s", msg.message_id, exc)
                finally:
                    ack_ids.append(msg.message_id)
            if ack_ids:
                self.broker.ack(self.config.alert_input_stream, self.config.alert_consumer_group, ack_ids)
        return drained

    def run_once(self) -> List[Dict[str, Any]]:
        """Drain alerts, read one batch of ML predictions, fuse decisions, publish, and ACK."""
        self._drain_alerts()

        ml_msgs = self.broker.read_batch(
            stream=self.config.ml_input_stream,
            group=self.config.consumer_group,
            consumer=self.config.consumer_name,
            count=self.config.batch_size,
            block_ms=self.config.block_ms,
        )
        if not ml_msgs:
            return []

        # Drain any alerts that arrived concurrently before correlating
        self._drain_alerts()

        decisions: List[Dict[str, Any]] = []
        ack_ids: List[str] = []

        for msg in ml_msgs:
            try:
                ml_env = msg.payload
                flow_id = ml_env.get("flow_id")
                sur_alert = self.alert_cache.pop(flow_id) if flow_id is not None else None
                decision = self.engine.fuse(ml_env, suricata_alert=sur_alert)

                verdict = decision["final_verdict"]
                with self._lock:
                    self._decisions_total += 1
                    if verdict == "DUAL_CONFIRMED_ATTACK":
                        self._dual_confirmed += 1
                    elif verdict == "ML_EVASION_ATTACK":
                        self._ml_evasion += 1
                    elif verdict == "PAYLOAD_SIGNATURE_ALERT":
                        self._payload_alerts += 1
                    elif verdict == "ZERO_DAY_SUSPECT":
                        self._zero_day += 1
                    elif verdict == "BENIGN":
                        self._benign += 1
                    if decision["conflict_resolved"]:
                        self._conflicts_resolved += 1
                    if decision["suppressed_duplicate"]:
                        self._duplicates_suppressed += 1

                if self.config.publish_benign_to_output or verdict != "BENIGN":
                    self.broker.publish(self.config.output_stream, decision)

                if verdict != "BENIGN" and not decision["suppressed_duplicate"]:
                    if decision["requires_xai"]:
                        self.broker.publish(self.config.xai_stream, decision)
                    self.broker.publish_pubsub(self.config.dashboard_channel, decision)

                decisions.append(decision)
            except Exception as exc:
                with self._lock:
                    self._errors += 1
                logger.warning("Layer 4 fusion failed on message %s: %s", msg.message_id, exc)
            finally:
                ack_ids.append(msg.message_id)

        if ack_ids:
            self.broker.ack(self.config.ml_input_stream, self.config.consumer_group, ack_ids)
        return decisions

    def run_forever(self, stop_event: Optional[threading.Event] = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            self.run_once()

    def metrics(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "decisions_total": self._decisions_total,
                "dual_confirmed": self._dual_confirmed,
                "ml_evasion": self._ml_evasion,
                "payload_alerts": self._payload_alerts,
                "zero_day": self._zero_day,
                "benign": self._benign,
                "conflicts_resolved": self._conflicts_resolved,
                "duplicates_suppressed": self._duplicates_suppressed,
                "errors": self._errors,
                "backend": self.broker.backend_name,
                "alert_cache": self.alert_cache.stats(),
            }


def _cli_main() -> int:
    parser = argparse.ArgumentParser(description="Layer 4 Enterprise Decision Fusion Worker CLI")
    parser.add_argument("--check", action="store_true", help="Check Layer 4 fusion config and broker connectivity")
    parser.add_argument("--run", action="store_true", help="Run continuous Decision Fusion worker")
    parser.add_argument("--replay-eve", type=str, default=None, help="Replay eve.json end-to-end through L1->L2->L3->L4")
    parser.add_argument("--backend", choices=["auto", "redis", "memory"], default=None)
    args = parser.parse_args()

    ing_cfg = IngestionConfig(backend=args.backend) if args.backend else IngestionConfig()
    fus_cfg = FusionConfig()
    worker = DecisionFusionWorker(config=fus_cfg, ingestion_config=ing_cfg)

    try:
        if args.check:
            payload = {
                "status": "ready",
                "config": {
                    "ml_input_stream": fus_cfg.ml_input_stream,
                    "alert_input_stream": fus_cfg.alert_input_stream,
                    "output_stream": fus_cfg.output_stream,
                    "xai_stream": fus_cfg.xai_stream,
                    "dashboard_channel": fus_cfg.dashboard_channel,
                    "allow_auto_drop_on_dual_confirm": fus_cfg.allow_auto_drop_on_dual_confirm,
                },
                "metrics": worker.metrics(),
                "broker_health": worker.broker.health(),
            }
            print(json.dumps(payload, indent=2))
            return 0

        if args.replay_eve:
            ingestor = EveIngestor(config=ing_cfg, broker=worker.broker, alert_cache=worker.alert_cache)
            ml_worker = MLInferenceWorker(config=InferenceConfig(), ingestion_config=ing_cfg, broker=worker.broker)
            ing_metrics = ingestor.ingest_file_once(Path(args.replay_eve))
            while ml_worker.run_once():
                pass
            decisions: List[Dict[str, Any]] = []
            while True:
                batch = worker.run_once()
                if not batch:
                    break
                decisions.extend(batch)
            print(
                json.dumps(
                    {
                        "ingestion": ing_metrics,
                        "inference": ml_worker.metrics(),
                        "fusion": worker.metrics(),
                        "sample_decisions": [
                            {
                                "flow_id": d["flow_id"],
                                "final_verdict": d["final_verdict"],
                                "severity": d["severity"],
                                "risk_score": d["risk_score"],
                                "recommended_action": d["recommended_action"],
                                "conflict_resolved": d["conflict_resolved"],
                            }
                            for d in decisions[:10]
                        ],
                    },
                    indent=2,
                )
            )
            return 0

        if args.run:
            stop_ev = threading.Event()
            print(f"Layer 4 DecisionFusionWorker running (backend={worker.broker.backend_name})")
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
