import json
import sys
import tempfile
import unittest
from pathlib import Path

import fakeredis

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from fusion import DecisionFusionWorker, FusionConfig
from inference import InferenceConfig, MLInferenceWorker
from ingestion import EveIngestor, IngestionConfig, MemoryStreamBroker, RedisStreamBroker
from predictor import NIDPSPipeline
from xai import AsyncXAIWorker, XAIConfig, build_windows_firewall_rule


class TestXAILayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.xai_pipeline = NIDPSPipeline(enable_xai=True, enable_window_state=False)

    def test_windows_firewall_rule_sanitization(self):
        cmd = build_windows_firewall_rule("192.168.1.99", 22, "TCP", "DUAL_CONFIRMED_ATTACK", "RECOMMEND_IPS_DROP")
        self.assertIn("netsh advfirewall firewall add rule", cmd)
        self.assertIn("remoteip=192.168.1.99", cmd)
        self.assertIn("localport=22", cmd)

        # Injection attempt rejected
        bad = build_windows_firewall_rule("192.168.1.99 & calc.exe", 22, "TCP", "ML_EVASION_ATTACK", "RECOMMEND_IPS_DROP")
        self.assertTrue(bad.startswith("#"))

        # Zero-day anomaly never produces a block rule
        zd = build_windows_firewall_rule("192.168.1.99", 443, "TCP", "ZERO_DAY_SUSPECT", "REVIEW_BEHAVIORAL_ANOMALY")
        self.assertTrue(zd.startswith("#"))

    def test_xai_worker_skips_benign_and_isolates_errors(self):
        ing_cfg = IngestionConfig(backend="memory")
        xai_cfg = XAIConfig()
        broker = MemoryStreamBroker(ing_cfg)
        worker = AsyncXAIWorker(
            config=xai_cfg,
            ingestion_config=ing_cfg,
            broker=broker,
            pipeline=self.xai_pipeline,
        )

        # Benign decision skipped + corrupted decision missing raw_flow isolated
        broker.publish(xai_cfg.input_stream, {"flow_id": 1, "final_verdict": "BENIGN"})
        broker.publish(xai_cfg.input_stream, {"flow_id": 2, "final_verdict": "ML_EVASION_ATTACK"})

        bundles = worker.run_once()
        self.assertEqual(len(bundles), 0)
        m = worker.metrics()
        self.assertEqual(m["skipped_benign"], 1)
        self.assertEqual(m["errors"], 1)

    def test_end_to_end_5_layers_l1_to_l5_role_aware_xai(self):
        fake_client = fakeredis.FakeRedis(decode_responses=True)
        ing_cfg = IngestionConfig(backend="redis")
        inf_cfg = InferenceConfig()
        fus_cfg = FusionConfig()
        xai_cfg = XAIConfig()
        broker = RedisStreamBroker(ing_cfg, redis_client=fake_client)

        ingestor = EveIngestor(config=ing_cfg, broker=broker)
        ml_worker = MLInferenceWorker(config=inf_cfg, ingestion_config=ing_cfg, broker=broker)
        fusion_worker = DecisionFusionWorker(config=fus_cfg, ingestion_config=ing_cfg, broker=broker)
        xai_worker = AsyncXAIWorker(
            config=xai_cfg,
            ingestion_config=ing_cfg,
            broker=broker,
            pipeline=self.xai_pipeline,
        )

        eve_lines = [
            json.dumps({
                "event_type": "alert",
                "flow_id": 9501,
                "timestamp": "2026-12-07T23:30:00Z",
                "src_ip": "192.168.1.99",
                "dest_ip": "10.0.0.15",
                "src_port": 44444,
                "dest_port": 22,
                "proto": "TCP",
                "alert": {
                    "signature_id": 2024888,
                    "signature": "ET SCAN SSH Brute Force Attempt",
                    "category": "Attempted Administrator Privilege Gain",
                    "severity": 1,
                    "action": "allowed",
                },
            }),
            json.dumps({
                "event_type": "flow",
                "flow_id": 9501,
                "timestamp": "2026-12-07T23:30:01Z",
                "src_ip": "192.168.1.99",
                "dest_ip": "10.0.0.15",
                "src_port": 44444,
                "dest_port": 22,
                "proto": "TCP",
                "flow": {"age": 0.05, "pkts_toserver": 4, "pkts_toclient": 0, "bytes_toserver": 240, "bytes_toclient": 0},
                "tcp": {"syn": True},
            }),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            eve_file = Path(tmpdir) / "eve.json"
            eve_file.write_text("\n".join(eve_lines) + "\n", encoding="utf-8")
            ingestor.ingest_file_once(eve_file)

        ml_worker.run_once()
        decisions = fusion_worker.run_once()
        self.assertEqual(len(decisions), 1)
        decision = decisions[0]

        bundles = xai_worker.run_once()
        self.assertEqual(len(bundles), 1)
        b = bundles[0]

        self.assertEqual(b["decision_id"], decision["decision_id"])
        self.assertEqual(b["flow_id"], 9501)
        self.assertIn("tier1", b["roles"])
        self.assertIn("tier2", b["roles"])
        self.assertIn("tier3", b["roles"])

        t1 = b["roles"]["tier1"]
        t2 = b["roles"]["tier2"]
        t3 = b["roles"]["tier3"]
        self.assertIn("9501" if False else "192.168.1.99", t1["headline"])
        self.assertGreater(len(t1["top_3_shap_drivers"]), 0)
        self.assertIn("mitre_attack", t2)
        self.assertIn("suricata", t2["enforcement_templates"])
        self.assertIn("windows_firewall", t2["enforcement_templates"])
        self.assertIn("latency_breakdown_ms", t3)
        self.assertGreater(len(t3["all_feature_attributions"]), 0)

        # Verify output stream received explanation bundle and xai_queue has 0 pending
        out_msgs = broker.read_batch(xai_cfg.output_stream, "test-dash-xai", "dx1", count=10, block_ms=5)
        self.assertEqual(len(out_msgs), 1)
        self.assertEqual(fake_client.xpending(xai_cfg.input_stream, xai_cfg.consumer_group)["pending"], 0)


if __name__ == "__main__":
    unittest.main()
