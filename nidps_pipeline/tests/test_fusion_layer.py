import json
import sys
import tempfile
import unittest
from pathlib import Path

import fakeredis

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from fusion import AlertDeduplicator, DecisionFusionEngine, DecisionFusionWorker, FusionConfig
from inference import InferenceConfig, MLInferenceWorker
from ingestion import EveIngestor, IngestionConfig, RedisStreamBroker
from predictor import NIDPSPipeline


def _make_ml_env(verdict="BENIGN", cls_name="benign", prob=0.01, anom=0.1, flow_id=1, src_ip="192.168.1.50"):
    return {
        "flow_id": flow_id,
        "timestamp": "2026-12-07T22:50:00Z",
        "src_ip": src_ip,
        "dst_ip": "10.0.0.15",
        "src_port": 51234,
        "dst_port": 445,
        "proto": "TCP",
        "inference_ms": 1.2,
        "ml_result": {
            "verdict": verdict,
            "predicted_class": cls_name,
            "classification_source": "TEST",
            "attack_probability": prob,
            "anomaly_score": anom,
        },
        "raw_flow": {"duration_s": 0.1, "bytes": 500, "packets": 4},
    }


def _make_sur_alert(action="ALERT", sid=2024001, sig="ET EXPLOIT SQL Injection", sev=1, is_ml_sid=False, flow_id=1):
    return {
        "flow_id": flow_id,
        "action": action,
        "sid": sid,
        "signature": sig,
        "category": "Web Application Attack",
        "severity": sev,
        "is_ml_generated_sid": is_ml_sid,
    }


class TestFusionLayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pipeline = NIDPSPipeline(enable_xai=False, enable_window_state=True)

    def setUp(self):
        self.pipeline.reset_window_state()

    def test_conflict_free_decision_matrix(self):
        engine = DecisionFusionEngine(FusionConfig(dedup_window_s=10.0))

        # 1. Reserved ML SID guard (no feedback self-confirmation)
        d_ml_block = engine.fuse(
            _make_ml_env("KNOWN_ATTACK", "brute-force", 0.95, flow_id=1, src_ip="10.1.1.1"),
            _make_sur_alert("DROP", sid=9001002, is_ml_sid=True, flow_id=1),
        )
        self.assertEqual(d_ml_block["final_verdict"], "ML_ENFORCED_BLOCK")
        self.assertEqual(d_ml_block["recommended_action"], "LOG_AND_EXPLAIN_BLOCKED")

        # 2. Independent DROP + ML Attack -> CONFIRMED_BLOCKED_ATTACK
        d_conf_block = engine.fuse(
            _make_ml_env("KNOWN_ATTACK", "web-attack", 0.92, flow_id=2, src_ip="10.1.1.2"),
            _make_sur_alert("DROP", sid=2024001, is_ml_sid=False, flow_id=2),
        )
        self.assertEqual(d_conf_block["final_verdict"], "CONFIRMED_BLOCKED_ATTACK")
        self.assertEqual(d_conf_block["severity"], "CRITICAL")

        # 3. Independent DROP + ML Benign -> SIGNATURE_BLOCKED_ONLY (conflict resolved)
        d_sig_drop = engine.fuse(
            _make_ml_env("BENIGN", "benign", 0.02, flow_id=3, src_ip="10.1.1.3"),
            _make_sur_alert("DROP", sid=2024002, is_ml_sid=False, flow_id=3),
        )
        self.assertEqual(d_sig_drop["final_verdict"], "SIGNATURE_BLOCKED_ONLY")
        self.assertTrue(d_sig_drop["conflict_resolved"])

        # 4. Independent ALERT + ML Known Attack -> DUAL_CONFIRMED_ATTACK
        d_dual = engine.fuse(
            _make_ml_env("KNOWN_ATTACK", "brute-force", 0.96, flow_id=4, src_ip="10.1.1.4"),
            _make_sur_alert("ALERT", sid=2024003, sig="ET SCAN SSH Brute", sev=1, flow_id=4),
        )
        self.assertEqual(d_dual["final_verdict"], "DUAL_CONFIRMED_ATTACK")
        self.assertEqual(d_dual["recommended_action"], "RECOMMEND_IPS_DROP")
        self.assertTrue(d_dual["manual_approval_required"])

        # 5. Independent ALERT + ML Benign -> PAYLOAD_SIGNATURE_ALERT (conflict resolved)
        d_payload = engine.fuse(
            _make_ml_env("BENIGN", "benign", 0.01, flow_id=5, src_ip="10.1.1.5"),
            _make_sur_alert("ALERT", sid=2024004, sig="ET WEB_SERVER SQLi", sev=1, flow_id=5),
        )
        self.assertEqual(d_payload["final_verdict"], "PAYLOAD_SIGNATURE_ALERT")
        self.assertEqual(d_payload["canonical_attack_class"], "web-attack")
        self.assertTrue(d_payload["conflict_resolved"])
        self.assertEqual(d_payload["recommended_action"], "ESCALATE_TIER2_TRIAGE")

        # 6. Suricata CLEAN + ML Known Attack -> ML_EVASION_ATTACK
        d_evasion = engine.fuse(_make_ml_env("KNOWN_ATTACK", "lateral-movement", 0.91, flow_id=6, src_ip="10.1.1.6"), None)
        self.assertEqual(d_evasion["final_verdict"], "ML_EVASION_ATTACK")
        self.assertEqual(d_evasion["recommended_action"], "RECOMMEND_IPS_DROP")
        self.assertIn("uncorroborated", d_evasion["decision_reason"].lower())
        self.assertNotIn("likely encrypted/evasive", d_evasion["decision_reason"].lower())

        # 7. Suricata CLEAN + ML Behavioral Anomaly -> ZERO_DAY_SUSPECT (never auto-block)
        d_zd = engine.fuse(_make_ml_env("BEHAVIORAL_ANOMALY", "behavioral-anomaly", 0.1, anom=0.72, flow_id=7, src_ip="10.1.1.7"), None)
        self.assertEqual(d_zd["final_verdict"], "ZERO_DAY_SUSPECT")
        self.assertEqual(d_zd["recommended_action"], "REVIEW_BEHAVIORAL_ANOMALY")
        self.assertTrue(d_zd["manual_approval_required"])
        self.assertIn("not a confirmed zero-day or attack", d_zd["decision_reason"].lower())

        # 8. Suricata CLEAN + ML Benign -> BENIGN
        d_benign = engine.fuse(_make_ml_env("BENIGN", "benign", 0.005, flow_id=8, src_ip="10.1.1.8"), None)
        self.assertEqual(d_benign["final_verdict"], "BENIGN")
        self.assertEqual(d_benign["recommended_action"], "ALLOW")
        self.assertFalse(d_benign["requires_xai"])

    def test_alert_deduplicator_window_and_counts(self):
        now = [500.0]
        dedup = AlertDeduplicator(window_s=10.0, maxsize=100, clock=lambda: now[0])

        is_dup, count = dedup.check_and_record("192.168.1.99", "ML_EVASION_ATTACK", "brute-force")
        self.assertFalse(is_dup)
        self.assertEqual(count, 1)

        is_dup2, count2 = dedup.check_and_record("192.168.1.99", "ML_EVASION_ATTACK", "brute-force")
        self.assertTrue(is_dup2)
        self.assertEqual(count2, 2)

        now[0] += 11.0
        is_dup3, count3 = dedup.check_and_record("192.168.1.99", "ML_EVASION_ATTACK", "brute-force")
        self.assertFalse(is_dup3)
        self.assertEqual(count3, 1)

    def test_end_to_end_layer1_to_layer2_to_layer3_to_layer4(self):
        fake_client = fakeredis.FakeRedis(decode_responses=True)
        ing_cfg = IngestionConfig(backend="redis")
        inf_cfg = InferenceConfig()
        fus_cfg = FusionConfig()
        broker = RedisStreamBroker(ing_cfg, redis_client=fake_client)

        ingestor = EveIngestor(config=ing_cfg, broker=broker)
        ml_worker = MLInferenceWorker(config=inf_cfg, ingestion_config=ing_cfg, broker=broker, pipeline=self.pipeline)
        # Separate alert_cache on fusion_worker to prove cross-stream correlation via nidps:alerts
        fusion_worker = DecisionFusionWorker(config=fus_cfg, ingestion_config=ing_cfg, broker=broker)

        eve_lines = [
            json.dumps({
                "event_type": "alert",
                "flow_id": 6001,
                "timestamp": "2026-12-07T22:50:00Z",
                "src_ip": "192.168.1.99",
                "dest_ip": "10.0.0.15",
                "src_port": 44444,
                "dest_port": 80,
                "proto": "TCP",
                "alert": {
                    "signature_id": 2024999,
                    "signature": "ET WEB_SERVER SQL Injection Attempt",
                    "category": "Web Application Attack",
                    "severity": 1,
                    "action": "allowed",
                },
            }),
            json.dumps({
                "event_type": "flow",
                "flow_id": 6001,
                "timestamp": "2026-12-07T22:50:01Z",
                "src_ip": "192.168.1.99",
                "dest_ip": "10.0.0.15",
                "src_port": 44444,
                "dest_port": 80,
                "proto": "TCP",
                "flow": {"age": 0.12, "pkts_toserver": 5, "pkts_toclient": 4, "bytes_toserver": 650, "bytes_toclient": 1200},
                "tcp": {"syn": True, "ack": True, "psh": True},
            }),
            json.dumps({
                "event_type": "flow",
                "flow_id": 6002,
                "timestamp": "2026-12-07T22:50:02Z",
                "src_ip": "192.168.1.50",
                "dest_ip": "1.1.1.1",
                "src_port": 55001,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"age": 1.1, "pkts_toserver": 10, "pkts_toclient": 15, "bytes_toserver": 1200, "bytes_toclient": 14000},
                "tcp": {"syn": True, "ack": True, "psh": True, "fin": True},
            }),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            eve_file = Path(tmpdir) / "eve.json"
            eve_file.write_text("\n".join(eve_lines) + "\n", encoding="utf-8")
            ingestor.ingest_file_once(eve_file)

        ml_envs = ml_worker.run_once()
        self.assertEqual(len(ml_envs), 2)

        decisions = fusion_worker.run_once()
        self.assertEqual(len(decisions), 2)
        self.assertEqual([d["flow_id"] for d in decisions], [6001, 6002])

        # Flow 6001 had a Suricata alert correlated via nidps:alerts -> never BENIGN
        d6001 = decisions[0]
        self.assertNotEqual(d6001["final_verdict"], "BENIGN")
        self.assertIsNotNone(d6001["evidence"]["suricata"])
        self.assertEqual(d6001["evidence"]["suricata"]["sid"], 2024999)
        self.assertTrue(d6001["requires_xai"])

        # Verify fused decisions and XAI queue streams
        fused_msgs = broker.read_batch(fus_cfg.output_stream, "test-dash-g", "d1", count=10, block_ms=5)
        self.assertEqual(len(fused_msgs), 2)

        xai_msgs = broker.read_batch(fus_cfg.xai_stream, "test-xai-g", "x1", count=10, block_ms=5)
        self.assertGreaterEqual(len(xai_msgs), 1)
        self.assertEqual(xai_msgs[0].payload["flow_id"], 6001)

        # Verify zero pending un-ACKed messages in Layer 4 consumer groups
        self.assertEqual(fake_client.xpending(fus_cfg.ml_input_stream, fus_cfg.consumer_group)["pending"], 0)
        self.assertEqual(fake_client.xpending(fus_cfg.alert_input_stream, fus_cfg.alert_consumer_group)["pending"], 0)

    def test_harmless_noise_guards_preserve_real_attacks(self):
        engine = DecisionFusionEngine(FusionConfig())

        # 1. Informational Suricata ET INFO (sev=3) + ML benign -> BENIGN
        et_info = {
            "sid": 2030001,
            "signature": "ET INFO Observed Google DNS over HTTPS Domain",
            "category": "Misc activity",
            "severity": 3,
            "action": "ALERT",
            "is_ml_generated_sid": False,
        }
        d_info = engine.fuse(_make_ml_env("BENIGN", "benign", 0.0001, flow_id=11), et_info)
        self.assertEqual(d_info["final_verdict"], "BENIGN")

        # 2. Windows LLMNR multicast UDP 5355 -> BENIGN
        llmnr_env = _make_ml_env("KNOWN_ATTACK", "reconnaissance", 0.85, flow_id=12, src_ip="192.168.1.16")
        llmnr_env["dst_ip"] = "224.0.0.252"
        llmnr_env["dst_port"] = 5355
        llmnr_env["proto"] = "UDP"
        self.assertEqual(engine.fuse(llmnr_env, None)["final_verdict"], "BENIGN")

        # 3. Outbound private->public single-SYN :443 -> BENIGN, whereas inbound public->private :443 still alerts
        out_https = _make_ml_env("KNOWN_ATTACK", "web-attack", 0.96, flow_id=13, src_ip="10.164.59.84")
        out_https["dst_ip"] = "104.18.37.228"
        out_https["dst_port"] = 443
        out_https["proto"] = "TCP"
        out_https["raw_flow"] = {"packets": 1, "flag_syn": 1, "flag_ack": 0, "src_unique_dst_ports_60s": 1}
        self.assertEqual(engine.fuse(out_https, None)["final_verdict"], "BENIGN")

        in_https = _make_ml_env("KNOWN_ATTACK", "web-attack", 0.96, flow_id=14, src_ip="185.220.101.44")
        in_https["dst_ip"] = "10.0.0.15"
        in_https["dst_port"] = 443
        in_https["proto"] = "TCP"
        in_https["raw_flow"] = {"packets": 1, "flag_syn": 1, "flag_ack": 0, "src_unique_dst_ports_60s": 1}
        self.assertEqual(engine.fuse(in_https, None)["final_verdict"], "ML_EVASION_ATTACK")


if __name__ == "__main__":
    unittest.main()
