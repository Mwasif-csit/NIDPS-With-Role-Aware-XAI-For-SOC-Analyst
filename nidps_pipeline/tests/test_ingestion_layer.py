import json
import sys
import tempfile
import unittest
from pathlib import Path

import fakeredis

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from ingestion import (
    EveIngestor,
    FlowAlertCache,
    IngestionConfig,
    MemoryStreamBroker,
    RedisStreamBroker,
    create_broker,
)
from predictor import NIDPSPipeline


class TestIngestionLayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = NIDPSPipeline()

    def test_flow_alert_cache_ttl_lru_and_precedence(self):
        now = [100.0]
        cache = FlowAlertCache(ttl_s=10.0, maxsize=2, clock=lambda: now[0])

        # Precedence: DROP > ALERT, lower severity wins
        cache.put({"flow_id": 1, "action": "ALERT", "severity": 2, "sid": 2001})
        cache.put({"flow_id": 1, "action": "ALERT", "severity": 3, "sid": 2002})
        self.assertEqual(cache.get(1)["sid"], 2001)

        cache.put({"flow_id": 1, "action": "DROP", "severity": 3, "sid": 9001002})
        self.assertEqual(cache.get(1)["action"], "DROP")
        self.assertEqual(cache.get(1)["sid"], 9001002)

        # LRU maxsize bound
        cache.put({"flow_id": 2, "action": "ALERT", "severity": 2, "sid": 2003})
        cache.put({"flow_id": 3, "action": "ALERT", "severity": 2, "sid": 2004})
        self.assertIsNone(cache.get(1))  # evicted as LRU
        self.assertIsNotNone(cache.get(2))
        self.assertIsNotNone(cache.get(3))

        # TTL expiration
        now[0] += 11.0
        self.assertIsNone(cache.pop(2))
        self.assertEqual(cache.prune_expired(), 1)

    def test_redis_stream_broker_with_fakeredis(self):
        fake_client = fakeredis.FakeRedis(decode_responses=True)
        cfg = IngestionConfig(backend="redis", stream_maxlen=50)
        broker = RedisStreamBroker(cfg, redis_client=fake_client)

        broker.ensure_group(cfg.flow_stream, cfg.consumer_group)
        broker.ensure_group(cfg.flow_stream, cfg.consumer_group)  # idempotent BUSYGROUP check

        msg_id = broker.publish(cfg.flow_stream, {"flow_id": 42, "bytes": 500})
        self.assertTrue(bool(msg_id))

        health = broker.health()
        self.assertEqual(health["backend"], "redis")
        self.assertTrue(health["connected"])
        self.assertEqual(health["flow_stream_len"], 1)

        batch = broker.read_batch(cfg.flow_stream, cfg.consumer_group, cfg.consumer_name, count=10, block_ms=5)
        self.assertEqual(len(batch), 1)
        self.assertEqual(batch[0].payload["flow_id"], 42)

        acked = broker.ack(cfg.flow_stream, cfg.consumer_group, [batch[0].message_id])
        self.assertEqual(acked, 1)

    def test_memory_stream_broker_contract(self):
        cfg = IngestionConfig(backend="memory", stream_maxlen=100)
        broker = MemoryStreamBroker(cfg)
        broker.ensure_group(cfg.flow_stream, cfg.consumer_group)

        mid = broker.publish(cfg.flow_stream, {"flow_id": 77, "packets": 4})
        self.assertTrue(bool(mid))
        batch = broker.read_batch(cfg.flow_stream, cfg.consumer_group, cfg.consumer_name, count=10, block_ms=5)
        self.assertEqual(len(batch), 1)
        self.assertEqual(batch[0].payload["flow_id"], 77)
        self.assertEqual(broker.ack(cfg.flow_stream, cfg.consumer_group, [batch[0].message_id]), 1)
        # Empty read respects timeout and returns []
        self.assertEqual(broker.read_batch(cfg.flow_stream, cfg.consumer_group, cfg.consumer_name, count=10, block_ms=5), [])

    def test_create_broker_auto_fallback_and_strict_redis_error(self):
        unreachable_url = "redis://127.0.0.1:6399/0"
        auto_broker = create_broker(IngestionConfig(backend="auto", redis_url=unreachable_url))
        self.assertEqual(auto_broker.backend_name, "memory")
        self.assertTrue(bool(auto_broker.health().get("fallback_reason")))

        credentialed_url = "redis://nidps:test-secret@127.0.0.1:6399/0"
        with self.assertRaises(ConnectionError) as raised:
            create_broker(IngestionConfig(backend="redis", redis_url=credentialed_url))
        self.assertNotIn("test-secret", str(raised.exception))

    def test_production_redis_requires_named_acl_and_tls_for_remote_hosts(self):
        IngestionConfig(
            backend="redis",
            redis_url="redis://nidps:test-secret@127.0.0.1:6379/0",
        ).validate_production_security()
        IngestionConfig(
            backend="redis",
            redis_url="rediss://nidps:test-secret@redis.internal:6379/0",
        ).validate_production_security()
        tls_config = IngestionConfig(
            backend="redis",
            redis_url="rediss://nidps:test-secret@redis.internal:6379/0",
        )
        tls_broker = RedisStreamBroker(tls_config)
        try:
            options = tls_broker.client.connection_pool.connection_kwargs
            self.assertTrue(options["ssl_check_hostname"])
            self.assertEqual(options["ssl_cert_reqs"], "required")
        finally:
            tls_broker.close()

        for redis_url in (
            "redis://127.0.0.1:6379/0",
            "redis://default:test-secret@127.0.0.1:6379/0",
            "redis://%64efault:test-secret@127.0.0.1:6379/0",
            "redis://nidps:test-secret@redis.internal:6379/0",
        ):
            with self.subTest(redis_url=redis_url):
                with self.assertRaises(ValueError):
                    IngestionConfig(backend="redis", redis_url=redis_url).validate_production_security()

    def test_end_to_end_layer1_eve_to_layer2_redis_to_ml_pipeline(self):
        fake_client = fakeredis.FakeRedis(decode_responses=True)
        cfg = IngestionConfig(backend="redis")
        broker = RedisStreamBroker(cfg, redis_client=fake_client)
        ingestor = EveIngestor(config=cfg, broker=broker)

        eve_lines = [
            json.dumps({
                "event_type": "alert",
                "flow_id": 5001,
                "timestamp": "2026-12-07T22:00:01Z",
                "src_ip": "192.168.1.99",
                "dest_ip": "10.0.0.15",
                "src_port": 55555,
                "dest_port": 22,
                "proto": "TCP",
                "alert": {"signature_id": 2024001, "signature": "ET SCAN SSH", "category": "Scan", "severity": 2, "action": "allowed"},
            }),
            json.dumps({"event_type": "dns", "flow_id": 5002, "dns": {"rrname": "example.com"}}),
            "{corrupt json line",
            json.dumps({
                "event_type": "flow",
                "flow_id": 5001,
                "timestamp": "2026-12-07T22:00:02Z",
                "src_ip": "192.168.1.99",
                "dest_ip": "10.0.0.15",
                "src_port": 55555,
                "dest_port": 22,
                "proto": "TCP",
                "flow": {"age": 0.15, "pkts_toserver": 6, "pkts_toclient": 2, "bytes_toserver": 480, "bytes_toclient": 160},
                "tcp": {"syn": True, "ack": True},
            }),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            eve_file = Path(tmpdir) / "eve.json"
            eve_file.write_text("\n".join(eve_lines) + "\n", encoding="utf-8")
            metrics = ingestor.ingest_file_once(eve_file)

        self.assertEqual(metrics["lines_read"], 4)
        self.assertEqual(metrics["alerts_cached"], 1)
        self.assertEqual(metrics["flows_published"], 1)
        self.assertEqual(metrics["ignored_events"], 2)
        self.assertEqual(metrics["errors"], 0)

        batch = broker.read_batch(cfg.flow_stream, cfg.consumer_group, cfg.consumer_name, count=10, block_ms=10)
        self.assertEqual(len(batch), 1)
        msg = batch[0]
        self.assertEqual(msg.payload["flow_id"], 5001)

        # Correlate flow_id with Suricata alert cache + run ML prediction
        sur_alert = ingestor.alert_cache.pop(msg.payload["flow_id"])
        self.assertIsNotNone(sur_alert)
        self.assertEqual(sur_alert["sid"], 2024001)

        ml_result = self.pipeline.predict_flow(msg.payload)
        self.assertIn(ml_result["verdict"], {"BENIGN", "KNOWN_ATTACK", "BEHAVIORAL_ANOMALY"})
        self.assertEqual(broker.ack(cfg.flow_stream, cfg.consumer_group, [msg.message_id]), 1)


if __name__ == "__main__":
    unittest.main()
