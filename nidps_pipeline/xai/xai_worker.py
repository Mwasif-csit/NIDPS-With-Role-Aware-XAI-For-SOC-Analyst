"""
Layer 5: Enterprise Async Role-Aware XAI Worker.

Consumes non-benign fused decisions from Layer 4 (`nidps:xai_queue`), computes
TreeSHAP explanations via `RoleAwareXAIEngine` for Tier-1 / Tier-2 / Tier-3 SOC roles,
and publishes enriched explanation bundles to `nidps:xai_explanations` and `nidps:dashboard_xai`.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from config import ATTACK_ML_CLASS_NAMES, CLASS_NAMES
from fusion import DecisionFusionWorker, FusionConfig
from inference import InferenceConfig, MLInferenceWorker
from ingestion import EveIngestor, IngestionConfig, StreamBroker, create_broker
from predictor import NIDPSPipeline, preprocess_single_flow

from .config import XAIConfig
from .role_formatter import EnterpriseRoleFormatter

logger = logging.getLogger(__name__)

_CLASS_NAME_TO_ID = {name: idx for idx, name in CLASS_NAMES.items()}


def _build_prediction_for_xai(fused_decision: Dict[str, Any]) -> Dict[str, Any]:
    """Reconstruct the prediction contract expected by `RoleAwareXAIEngine.explain_flow()`."""
    ml_ev = (fused_decision.get("evidence") or {}).get("ml") or {}
    pred_cls = str(ml_ev.get("predicted_class", fused_decision.get("canonical_attack_class", "benign")))
    verdict = str(ml_ev.get("verdict", "BENIGN"))
    if pred_cls == "behavioral-anomaly":
        cls_id = -1
    elif pred_cls == "unclassified-known-attack":
        cls_id = -2
    else:
        cls_id = int(_CLASS_NAME_TO_ID.get(pred_cls, -2))

    class_probs = ml_ev.get("class_probabilities")
    if not isinstance(class_probs, dict):
        class_probs = {c: 0.0 for c in ATTACK_ML_CLASS_NAMES}

    return {
        "verdict": verdict,
        "predicted_class": pred_cls,
        "predicted_class_id": cls_id,
        "classification_source": ml_ev.get("classification_source", "FUSION"),
        "attack_probability": float(ml_ev.get("attack_probability", 0.0) or 0.0),
        "anomaly_score": float(ml_ev.get("anomaly_score", 0.0) or 0.0),
        "is_behavioral_anomaly": verdict == "BEHAVIORAL_ANOMALY",
        "class_probabilities": class_probs,
    }


class AsyncXAIWorker:
    """Consumes `nidps:xai_queue` and produces Tier-1/2/3 TreeSHAP explanation bundles."""

    def __init__(
        self,
        config: Optional[XAIConfig] = None,
        ingestion_config: Optional[IngestionConfig] = None,
        broker: Optional[StreamBroker] = None,
        pipeline: Optional[NIDPSPipeline] = None,
    ) -> None:
        self.config = config or XAIConfig()
        self.ingestion_config = ingestion_config or IngestionConfig()
        self.broker = broker or create_broker(self.ingestion_config)
        self.pipeline = pipeline or NIDPSPipeline(enable_xai=True, enable_window_state=False)
        if self.pipeline.xai is None:
            raise RuntimeError("AsyncXAIWorker requires a NIDPSPipeline with enable_xai=True.")

        self.broker.ensure_group(self.config.input_stream, self.config.consumer_group)

        self._lock = threading.Lock()
        self._explained_total = 0
        self._skipped_benign = 0
        self._errors = 0
        self._total_xai_ms = 0.0
        self._max_xai_ms = 0.0

    def explain_decision(self, fused_decision: Dict[str, Any]) -> Dict[str, Any]:
        """Compute Tier-1/2/3 TreeSHAP explanations for a single Layer 4 fused decision."""
        raw_flow = fused_decision.get("raw_flow")
        if not isinstance(raw_flow, dict):
            raise ValueError("Fused decision is missing 'raw_flow' telemetry required for TreeSHAP.")

        t0 = time.perf_counter()
        row_dict, X_op = preprocess_single_flow(raw_flow, self.pipeline.op_features)
        X_mc = np.array([[row_dict[f] for f in self.pipeline.mc_features]], dtype=np.float32)
        pred_dict = _build_prediction_for_xai(fused_decision)

        raw_role_outputs: Dict[str, Dict[str, Any]] = {}
        for role in self.config.roles:
            raw_role_outputs[role] = self.pipeline.xai.explain_flow(
                X_op,
                pred_dict,
                role=role,
                flow_meta=raw_flow,
                row_vals_dict=row_dict,
                X_mc_row=X_mc,
            )

        xai_ms = (time.perf_counter() - t0) * 1000.0
        bundle = EnterpriseRoleFormatter.format_bundle(fused_decision, raw_role_outputs, xai_ms)

        with self._lock:
            self._explained_total += 1
            self._total_xai_ms += xai_ms
            if xai_ms > self._max_xai_ms:
                self._max_xai_ms = xai_ms
        return bundle

    def run_once(self) -> List[Dict[str, Any]]:
        """Read one batch from `nidps:xai_queue`, explain alerts, publish, and ACK."""
        messages = self.broker.read_batch(
            stream=self.config.input_stream,
            group=self.config.consumer_group,
            consumer=self.config.consumer_name,
            count=self.config.batch_size,
            block_ms=self.config.block_ms,
        )
        if not messages:
            return []

        bundles: List[Dict[str, Any]] = []
        ack_ids: List[str] = []

        for msg in messages:
            try:
                decision = msg.payload
                if self.config.skip_benign and decision.get("final_verdict") == "BENIGN":
                    with self._lock:
                        self._skipped_benign += 1
                    continue

                bundle = self.explain_decision(decision)
                self.broker.publish(self.config.output_stream, bundle)
                self.broker.publish_pubsub(self.config.dashboard_channel, bundle)
                bundles.append(bundle)
            except Exception as exc:
                with self._lock:
                    self._errors += 1
                logger.warning("Layer 5 XAI failed on message %s: %s", msg.message_id, exc)
            finally:
                ack_ids.append(msg.message_id)

        if ack_ids:
            self.broker.ack(self.config.input_stream, self.config.consumer_group, ack_ids)
        return bundles

    def run_forever(self, stop_event: Optional[threading.Event] = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            self.run_once()

    def metrics(self) -> Dict[str, Any]:
        with self._lock:
            avg_ms = (
                round(self._total_xai_ms / self._explained_total, 3)
                if self._explained_total > 0
                else 0.0
            )
            return {
                "explained_total": self._explained_total,
                "skipped_benign": self._skipped_benign,
                "errors": self._errors,
                "avg_xai_ms": avg_ms,
                "max_xai_ms": round(self._max_xai_ms, 3),
                "roles": list(self.config.roles),
                "backend": self.broker.backend_name,
                "input_stream": self.config.input_stream,
                "output_stream": self.config.output_stream,
            }


def _cli_main() -> int:
    parser = argparse.ArgumentParser(description="Layer 5 Enterprise Async Role-Aware XAI Worker CLI")
    parser.add_argument("--check", action="store_true", help="Verify TreeSHAP XAI engine and broker connectivity")
    parser.add_argument("--run", action="store_true", help="Run continuous Async XAI worker")
    parser.add_argument("--replay-eve", type=str, default=None, help="Replay eve.json end-to-end L1->L2->L3->L4->L5")
    parser.add_argument("--backend", choices=["auto", "redis", "memory"], default=None)
    args = parser.parse_args()

    ing_cfg = IngestionConfig(backend=args.backend) if args.backend else IngestionConfig()
    xai_cfg = XAIConfig()
    worker = AsyncXAIWorker(config=xai_cfg, ingestion_config=ing_cfg)

    try:
        if args.check:
            payload = {
                "status": "ready",
                "xai_explainer_loaded": worker.pipeline.xai is not None,
                "metrics": worker.metrics(),
                "broker_health": worker.broker.health(),
            }
            print(json.dumps(payload, indent=2))
            return 0

        if args.replay_eve:
            ingestor = EveIngestor(config=ing_cfg, broker=worker.broker)
            ml_w = MLInferenceWorker(config=InferenceConfig(), ingestion_config=ing_cfg, broker=worker.broker)
            fus_w = DecisionFusionWorker(
                config=FusionConfig(),
                ingestion_config=ing_cfg,
                broker=worker.broker,
                alert_cache=ingestor.alert_cache,
            )
            ingestor.ingest_file_once(Path(args.replay_eve))
            while ml_w.run_once():
                pass
            while fus_w.run_once():
                pass
            bundles: List[Dict[str, Any]] = []
            while True:
                batch = worker.run_once()
                if not batch:
                    break
                bundles.extend(batch)
            print(
                json.dumps(
                    {
                        "xai_metrics": worker.metrics(),
                        "sample_bundles": [
                            {
                                "flow_id": b["flow_id"],
                                "final_verdict": b["final_verdict"],
                                "xai_ms": b["xai_ms"],
                                "tier1_headline": b["roles"].get("tier1", {}).get("headline"),
                            }
                            for b in bundles[:5]
                        ],
                    },
                    indent=2,
                )
            )
            return 0

        if args.run:
            stop_ev = threading.Event()
            print(f"Layer 5 AsyncXAIWorker running (backend={worker.broker.backend_name})")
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
