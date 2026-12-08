import json
import sys
import tempfile
import unittest
from pathlib import Path

import fakeredis

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from inference import InferenceConfig, MLInferenceWorker
from ingestion import EveIngestor, IngestionConfig, MemoryStreamBroker, RedisStreamBroker
from predictor import NIDPSPipeline


class TestInferenceLayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = NIDPSPipeline(enable_xai=False, enable_window_state=True)

    def setUp(self):
        self.pipeline.reset_window_state()

    def test_ml_worker_consumes_redis_stream_and_acks(self):
        fake_client = fakeredis.FakeRedis(decode_responses=True)
        ing_cfg = IngestionConfig(backend="redis")
        inf_cfg = InferenceConfig()
        broker = RedisStreamBroker(ing_cfg, redis_client=fake_client)

        worker = MLInferenceWorker(
            config=inf_cfg,
            ingestion_config=ing_cfg,
            broker=broker,
            pipeline=self.pipeline,
        )

        broker.publish(
            inf_cfg.input_stream,
            {
                "flow_id": 7001,
                "timestamp": "2026-12-07T22:30:00Z",
                "src_ip": "192.168.1.50",
                "dst_ip": "10.0.0.20",
                "src_port": 51234,
                "dst_port": 443,
                "duration_s": 0.2,
                "bytes": 1500,
                "packets": 10,
                "proto_tcp": 1,
                "proto_udp": 0,
                "proto_icmp": 0,
                "flag_syn": 1,
                "flag_ack": 1,
                "flag_psh": 1,
                "is_encrypted_port": 1,
            },
        )

        envelopes = worker.run_once()
        self.assertEqual(len(envelopes), 1)
        env = envelopes[0]
        self.assertEqual(env["flow_id"], 7001)
        self.assertIn(env["ml_result"]["verdict"], {"BENIGN", "KNOWN_ATTACK", "BEHAVIORAL_ANOMALY"})
        self.assertGreaterEqual(env["inference_ms"], 0.0)

        # Verify output stream received the prediction envelope
        out_msgs = broker.read_batch(inf_cfg.output_stream, "test-fusion-group", "c1", count=10, block_ms=5)
        self.assertEqual(len(out_msgs), 1)
        self.assertEqual(out_msgs[0].payload["flow_id"], 7001)

        # Verify input stream message was ACKed (0 pending in group)
        pending_info = fake_client.xpending(inf_cfg.input_stream, inf_cfg.consumer_group)
        self.assertEqual(pending_info["pending"], 0)

    def test_end_to_end_layer1_to_layer2_to_layer3(self):
        fake_client = fakeredis.FakeRedis(decode_responses=True)
        ing_cfg = IngestionConfig(backend="redis")
        inf_cfg = InferenceConfig()
        broker = RedisStreamBroker(ing_cfg, redis_client=fake_client)
        ingestor = EveIngestor(config=ing_cfg, broker=broker)
        worker = MLInferenceWorker(
            config=inf_cfg,
            ingestion_config=ing_cfg,
            broker=broker,
            pipeline=self.pipeline,
        )

        eve_lines = [
            json.dumps({
                "event_type": "flow",
                "flow_id": 8001,
                "timestamp": "2026-12-07T22:31:00Z",
                "src_ip": "192.168.1.99",
                "dest_ip": "10.0.0.15",
                "src_port": 44444,
                "dest_port": 445,
                "proto": "TCP",
                "flow": {"age": 0.02, "pkts_toserver": 2, "pkts_toclient": 0, "bytes_toserver": 120, "bytes_toclient": 0},
                "tcp": {"syn": True},
            }),
            json.dumps({
                "event_type": "flow",
                "flow_id": 8002,
                "timestamp": "2026-12-07T22:31:01Z",
                "src_ip": "192.168.1.50",
                "dest_ip": "93.184.216.34",
                "src_port": 52100,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"age": 1.2, "pkts_toserver": 12, "pkts_toclient": 18, "bytes_toserver": 1800, "bytes_toclient": 12000},
                "tcp": {"syn": True, "ack": True, "psh": True, "fin": True},
            }),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            eve_file = Path(tmpdir) / "eve.json"
            eve_file.write_text("\n".join(eve_lines) + "\n", encoding="utf-8")
            ingestor.ingest_file_once(eve_file)

        envelopes = worker.run_once()
        self.assertEqual(len(envelopes), 2)
        self.assertEqual([e["flow_id"] for e in envelopes], [8001, 8002])

        m = worker.metrics()
        self.assertGreaterEqual(m["flows_processed"], 2)
        self.assertEqual(m["errors"], 0)
        self.assertEqual(m["backend"], "redis")

    def test_error_isolation_and_publish_benign_filter(self):
        ing_cfg = IngestionConfig(backend="memory")
        inf_cfg = InferenceConfig(publish_benign=False)
        broker = MemoryStreamBroker(ing_cfg)
        worker = MLInferenceWorker(
            config=inf_cfg,
            ingestion_config=ing_cfg,
            broker=broker,
            pipeline=self.pipeline,
        )

        # Malformed flow (missing required duration_s) + valid benign HTTPS download
        broker.publish(inf_cfg.input_stream, {"flow_id": 9001, "bytes": 100})
        broker.publish(
            inf_cfg.input_stream,
            {
                "flow_id": 9002,
                "timestamp": "2026-12-07T22:32:00Z",
                "src_ip": "192.168.1.10",
                "dst_ip": "1.1.1.1",
                "src_port": 55000,
                "dst_port": 443,
                "duration_s": 1.5,
                "bytes": 15000,
                "packets": 20,
                "proto_tcp": 1,
                "flag_syn": 1,
                "flag_ack": 1,
                "flag_psh": 1,
                "flag_fin": 1,
                "is_encrypted_port": 1,
            },
        )

        envelopes = worker.run_once()
        self.assertEqual(len(envelopes), 1)
        self.assertEqual(envelopes[0]["flow_id"], 9002)
        self.assertEqual(worker.metrics()["errors"], 1)

        if envelopes[0]["ml_result"]["verdict"] == "BENIGN":
            out_msgs = broker.read_batch(inf_cfg.output_stream, "g1", "c1", count=10, block_ms=5)
            self.assertEqual(len(out_msgs), 0)


if __name__ == "__main__":
    unittest.main()
