import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from predictor import NIDPSPipeline
from suricata_layer import (
    SuricataConfig,
    SuricataEngine,
    eve_flow_to_ml_dict,
    extract_suricata_alert,
    find_suricata_binary,
    parse_eve_line,
    parse_tcp_flags,
)


class TestSuricataLayer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = SuricataEngine()
        cls.pipeline = NIDPSPipeline()

    @unittest.skipUnless(os.name == "nt" and find_suricata_binary() is not None, "Requires Windows Suricata installation")
    def test_capabilities_and_config_validation(self):
        caps = self.engine.capabilities
        self.assertTrue(caps.version.startswith("8."))
        self.assertTrue(caps.npcap)
        ok, output = self.engine.validate_config()
        self.assertTrue(ok, msg=f"suricata -T failed:\n{output}")

    @unittest.skipUnless(os.name == "nt" and find_suricata_binary() is not None, "Requires Windows Suricata installation")
    def test_windows_adapter_discovery_and_resolve(self):
        adapters = self.engine.list_interfaces()
        self.assertGreater(len(adapters), 0)
        first = adapters[0]
        self.assertTrue(first["npcap_device"].startswith("\\Device\\NPF_{"))
        self.assertTrue(bool(first["ipv4"]))

        auto_dev = self.engine.resolve_interface("auto")
        self.assertTrue(auto_dev.startswith("\\Device\\NPF_{"))
        self.assertIn(auto_dev, {a["npcap_device"] for a in adapters})
        resolved_first = self.engine.resolve_interface(first["name"])
        self.assertEqual(resolved_first, first["npcap_device"])

    @unittest.skipUnless(os.name == "nt" and find_suricata_binary() is not None, "Requires Windows Suricata installation")
    def test_build_command_guards(self):
        cmd = self.engine.build_command(mode="ids", interface="auto")
        self.assertIn("-i", cmd)
        idx = cmd.index("-i")
        self.assertTrue(cmd[idx + 1].startswith("\\Device\\NPF_{"))
        with self.assertRaises(RuntimeError):
            self.engine.build_command(mode="windivert")
        with self.assertRaises(RuntimeError):
            self.engine.build_command(mode="nfqueue")

    def test_parse_eve_line_filtering(self):
        self.assertIsNone(parse_eve_line(""))
        self.assertIsNone(parse_eve_line("{bad json"))
        self.assertIsNone(parse_eve_line(json.dumps({"event_type": "dns", "flow_id": 1})))
        self.assertIsNone(parse_eve_line(json.dumps({"event_type": "stats"})))

        flow_ev = parse_eve_line(json.dumps({"event_type": "flow", "flow_id": 10}))
        alert_ev = parse_eve_line(json.dumps({"event_type": "alert", "flow_id": 10}))
        drop_ev = parse_eve_line(json.dumps({"event_type": "drop", "flow_id": 10}))
        self.assertEqual(flow_ev["event_type"], "flow")
        self.assertEqual(alert_ev["event_type"], "alert")
        self.assertEqual(drop_ev["event_type"], "drop")

    def test_tcp_flags_boolean_and_hex_bitmask(self):
        # 0x1b = 0x01 (FIN) | 0x02 (SYN) | 0x08 (PSH) | 0x10 (ACK)
        parsed = parse_tcp_flags({"tcp_flags": "1b"})
        self.assertEqual(parsed["flag_fin"], 1)
        self.assertEqual(parsed["flag_syn"], 1)
        self.assertEqual(parsed["flag_psh"], 1)
        self.assertEqual(parsed["flag_ack"], 1)
        self.assertEqual(parsed["flag_rst"], 0)
        self.assertEqual(parsed["flag_urg"], 0)

    def test_eve_flow_to_ml_end_to_end_prediction(self):
        eve_tcp = {
            "event_type": "flow",
            "flow_id": 998877,
            "timestamp": "2026-12-07T21:00:01.350Z",
            "src_ip": "192.168.1.50",
            "dest_ip": "10.0.0.15",
            "src_port": 54321,
            "dest_port": 443,
            "proto": "TCP",
            "flow": {
                "start": "2026-12-07T21:00:01.100Z",
                "end": "2026-12-07T21:00:01.350Z",
                "pkts_toserver": 8,
                "pkts_toclient": 4,
                "bytes_toserver": 1200,
                "bytes_toclient": 400,
            },
            "tcp": {"syn": True, "ack": True, "psh": True},
        }
        ml_dict = eve_flow_to_ml_dict(eve_tcp)
        self.assertAlmostEqual(ml_dict["duration_s"], 0.25, places=3)
        self.assertEqual(ml_dict["bytes"], 1600)
        self.assertEqual(ml_dict["packets"], 12)
        self.assertEqual(ml_dict["proto_tcp"], 1)
        self.assertEqual(ml_dict["is_encrypted_port"], 1)

        pred = self.pipeline.predict_flow(ml_dict)
        self.assertIn(pred["verdict"], {"BENIGN", "KNOWN_ATTACK", "BEHAVIORAL_ANOMALY"})

        # UDP & ICMP conversions
        eve_udp = {
            "event_type": "flow",
            "flow_id": 1122,
            "src_ip": "192.168.1.60",
            "dest_ip": "8.8.8.8",
            "src_port": 51000,
            "dest_port": 53,
            "proto": "UDP",
            "flow": {"age": 0.05, "pkts_toserver": 1, "pkts_toclient": 1, "bytes_toserver": 64, "bytes_toclient": 128},
        }
        udp_dict = eve_flow_to_ml_dict(eve_udp)
        self.assertEqual(udp_dict["proto_udp"], 1)
        self.assertIn(
            self.pipeline.predict_flow(udp_dict)["verdict"],
            {"BENIGN", "KNOWN_ATTACK", "BEHAVIORAL_ANOMALY"},
        )

        eve_icmp = {
            "event_type": "flow",
            "flow_id": 1123,
            "src_ip": "192.168.1.60",
            "dest_ip": "10.0.0.1",
            "proto": "ICMP",
            "flow": {"age": 0.01, "pkts_toserver": 1, "pkts_toclient": 0, "bytes_toserver": 64, "bytes_toclient": 0},
        }
        icmp_dict = eve_flow_to_ml_dict(eve_icmp)
        self.assertEqual(icmp_dict["proto_icmp"], 1)
        self.assertIn(self.pipeline.predict_flow(icmp_dict)["verdict"], {"BENIGN", "KNOWN_ATTACK", "BEHAVIORAL_ANOMALY"})

    def test_extract_suricata_alert_sid_classification(self):
        ml_drop = {
            "event_type": "drop",
            "flow_id": 555,
            "src_ip": "10.0.0.99",
            "dest_ip": "10.0.0.15",
            "src_port": 44444,
            "dest_port": 22,
            "proto": "TCP",
            "alert": {
                "signature_id": 9001002,
                "signature": "NIDPS BRUTE-FORCE [T1110]",
                "category": "Attempted Administrator Privilege Gain",
                "severity": 1,
                "action": "blocked",
            },
        }
        norm_ml = extract_suricata_alert(ml_drop)
        self.assertTrue(norm_ml["is_ml_generated_sid"])
        self.assertEqual(norm_ml["action"], "DROP")

        et_alert = {
            "event_type": "alert",
            "flow_id": 556,
            "src_ip": "10.0.0.99",
            "dest_ip": "10.0.0.15",
            "src_port": 44445,
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "signature_id": 2024001,
                "signature": "ET SCAN Nmap Scripting Engine",
                "category": "Attempted Information Leak",
                "severity": 2,
                "action": "allowed",
            },
        }
        norm_et = extract_suricata_alert(et_alert)
        self.assertFalse(norm_et["is_ml_generated_sid"])
        self.assertEqual(norm_et["action"], "ALERT")

    def test_add_dynamic_rule_validation_and_guards(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_file = Path(tmpdir) / "ml_dynamic.rules"
            cfg = SuricataConfig(dynamic_rules_path=rules_file)
            eng = SuricataEngine(cfg)

            valid_rule = 'drop tcp 192.168.1.99 any -> $HOME_NET 22 (msg:"NIDPS BRUTE-FORCE"; sid:9001002; rev:1;)'
            res = eng.add_dynamic_rule(valid_rule, validate=False)
            self.assertEqual(res["sid"], 9001002)
            self.assertIn("sid:9001002;", rules_file.read_text(encoding="utf-8"))

            # Duplicate SID rejected
            with self.assertRaises(ValueError):
                eng.add_dynamic_rule(valid_rule, validate=False)

            # Out-of-range SID rejected
            with self.assertRaises(ValueError):
                eng.add_dynamic_rule('alert tcp any any -> any any (msg:"bad"; sid:100; rev:1;)', validate=False)

            # Newline injection rejected
            with self.assertRaises(ValueError):
                eng.add_dynamic_rule(valid_rule + "\ndrop ip any any -> any any (sid:9001003;)", validate=False)


if __name__ == "__main__":
    unittest.main()
