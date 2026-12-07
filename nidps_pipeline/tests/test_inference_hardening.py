import unittest

import numpy as np
import pandas as pd

from nidps_pipeline.training.automl_trainer import (
    _compact_weighted_set,
    _find_hybrid_anomaly_threshold,
    _find_low_fn_threshold,
)
from nidps_pipeline.config import OPERATIONAL_FEATURES
from nidps_pipeline.predictor import (
    SlidingWindowTracker,
    _validate_sklearn_version,
    preprocess_raw_flows,
    preprocess_single_flow,
)
from nidps_pipeline.xai_engine import RoleAwareXAIEngine


class InferenceHardeningTests(unittest.TestCase):
    def test_missing_batch_fields_match_single_flow_defaults(self):
        flow = {"duration_s": 0.1, "bytes": 100, "packets": 1}
        batch = preprocess_raw_flows(pd.DataFrame([flow]))
        _, single_features = preprocess_single_flow(flow)

        np.testing.assert_allclose(
            batch[OPERATIONAL_FEATURES].to_numpy(dtype=np.float32),
            single_features,
        )

    def test_required_measurements_cannot_silently_default(self):
        with self.assertRaisesRegex(ValueError, "duration_s"):
            preprocess_single_flow({"bytes": 100, "packets": 1})
        with self.assertRaisesRegex(ValueError, "duration_s"):
            preprocess_raw_flows(pd.DataFrame([{"bytes": 100, "packets": 1}]))

    def test_invalid_flow_values_fail_explicitly(self):
        invalid_flows = (
            {"duration_s": float("inf")},
            {"bytes": "not-a-number"},
            {"packets": -1},
            {"src_port": 65536},
        )
        for flow in invalid_flows:
            with self.subTest(flow=flow):
                with self.assertRaises(ValueError):
                    preprocess_single_flow(flow)

    def test_invalid_batch_values_fail_explicitly(self):
        with self.assertRaisesRegex(ValueError, "duration_s"):
            preprocess_raw_flows(pd.DataFrame([{
                "duration_s": float("inf"), "bytes": 0, "packets": 1,
            }]))

    def test_compaction_retains_every_unique_rare_class_row_and_weight(self):
        data = []
        for label in (0, 1):
            for row_id in range(3):
                data.append({
                    "row_id": f"{label}-{row_id}",
                    "label_multiclass": label,
                    "flow_weight": row_id + 1,
                })
        for label in (2, 3, 4, 5):
            for row_id in range(2):
                data.append({
                    "row_id": f"{label}-{row_id}",
                    "label_multiclass": label,
                    "flow_weight": row_id + 1,
                })

        frame = pd.DataFrame(data)
        compacted = _compact_weighted_set(frame, max_rows=12)

        for label in (2, 3, 4, 5):
            original_class = frame[frame["label_multiclass"] == label]
            compacted_class = compacted[compacted["label_multiclass"] == label]
            self.assertEqual(set(compacted_class["row_id"]), set(original_class["row_id"]))
            self.assertEqual(compacted_class["flow_weight"].sum(), original_class["flow_weight"].sum())

    def test_binary_threshold_enforces_declared_validation_constraints(self):
        y_true = np.array([0] * 1000 + [1] * 1000)
        y_prob = np.array([0.1] * 1000 + [0.9] * 1000)
        weights = np.ones_like(y_true, dtype=np.float64)

        threshold = _find_low_fn_threshold(y_true, y_prob, weights)
        prediction = y_prob >= threshold
        fp = np.sum((y_true == 0) & prediction)
        tn = np.sum((y_true == 0) & ~prediction)
        fn = np.sum((y_true == 1) & ~prediction)
        tp = np.sum((y_true == 1) & prediction)

        self.assertGreaterEqual((tn + tp) / len(y_true), 0.9965)
        self.assertLessEqual(fp / max(fp + tn, 1), 0.0035)

    def test_threshold_selection_fails_without_feasible_operating_point(self):
        y_true = np.array([0, 1])
        y_prob = np.array([0.5, 0.5])
        weights = np.ones(2, dtype=np.float64)

        with self.assertRaisesRegex(ValueError, "do not deploy"):
            _find_low_fn_threshold(y_true, y_prob, weights)

    def test_hybrid_anomaly_threshold_obeys_total_fpr_cap(self):
        y_true = np.array([0] * 10 + [1] * 5)
        binary_flag = np.array([True] + [False] * 14)
        anomaly_scores = np.array([
            0.1, 0.99, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9,
            0.98, 0.98, 0.7, 0.6, 0.5,
        ])
        weights = np.ones(15)
        eligible = np.ones(15, dtype=bool)

        threshold = _find_hybrid_anomaly_threshold(
            y_true, binary_flag, anomaly_scores, weights, eligible, max_fpr=0.2
        )
        hybrid_flag = binary_flag | (eligible & ~binary_flag & (anomaly_scores >= threshold))
        fpr = np.sum((y_true == 0) & hybrid_flag) / np.sum(y_true == 0)

        self.assertAlmostEqual(fpr, 0.2)
        self.assertEqual(threshold, 0.98)

    def test_hybrid_threshold_fails_if_binary_model_already_breaks_cap(self):
        with self.assertRaisesRegex(ValueError, "binary model already exceeds"):
            _find_hybrid_anomaly_threshold(
                np.array([0, 0, 1]),
                np.array([True, False, True]),
                np.array([0.9, 0.1, 0.8]),
                np.ones(3),
                np.ones(3, dtype=bool),
                max_fpr=0.25,
            )

    def test_hybrid_threshold_avoids_fp_when_no_attack_can_fit_the_budget(self):
        labels = np.array([0] * 10 + [1])
        binary_flag = np.array([True] + [False] * 10)
        anomaly_scores = np.array([0.1] + [0.9] + [0.2] * 8 + [0.8])
        weights = np.ones(11)

        threshold = _find_hybrid_anomaly_threshold(
            labels,
            binary_flag,
            anomaly_scores,
            weights,
            np.ones(11, dtype=bool),
            max_fpr=0.1,
        )

        self.assertGreater(threshold, 1.0)

    def test_behavioral_anomaly_rules_do_not_recommend_blocking(self):
        engine = RoleAwareXAIEngine.__new__(RoleAwareXAIEngine)

        rules = engine._generate_ips_rules(
            "behavioral-anomaly", {"src_ip": "192.0.2.1"}, verdict="BEHAVIORAL_ANOMALY"
        )

        self.assertEqual(rules["action"], "REVIEW_BEHAVIORAL_ANOMALY")
        self.assertIn("No automatic block", rules["iptables"])
        self.assertNotIn("-j DROP", rules["iptables"])
        self.assertTrue(rules["suricata"].startswith("alert "))

    def test_artifact_runtime_version_mismatch_fails_clearly(self):
        with self.assertRaisesRegex(RuntimeError, "require scikit-learn 1.9.1"):
            _validate_sklearn_version("1.8.0")

    def test_sliding_window_tracker_counts_eviction_and_host_bound(self):
        tracker = SlidingWindowTracker(window_seconds=60.0, max_hosts=2)
        f1 = tracker.record_and_compute(
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.1.1", "dst_port": 80, "bytes": 100, "flag_syn": 1},
            timestamp=100.0,
        )
        self.assertEqual(f1["src_flows_60s"], 1.0)
        self.assertEqual(f1["src_unique_dst_ports_60s"], 1.0)
        self.assertEqual(f1["src_bytes_std_60s"], 0.0)

        f2 = tracker.record_and_compute(
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.1.1", "dst_port": 443, "bytes": 300, "flag_syn": 1},
            timestamp=110.0,
        )
        self.assertEqual(f2["src_flows_60s"], 2.0)
        self.assertEqual(f2["src_unique_dst_ports_60s"], 2.0)
        self.assertEqual(f2["src_same_dport_flows_60s"], 1.0)
        self.assertEqual(f2["src_dst_pair_flows_60s"], 2.0)
        self.assertAlmostEqual(f2["src_bytes_std_60s"], 100.0, places=5)

        # Past-60s eviction: timestamp=170.0 evicts event at 100.0 (170 - 60 = 110)
        f3 = tracker.record_and_compute(
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.1.1", "dst_port": 443, "bytes": 300, "flag_syn": 1},
            timestamp=170.0,
        )
        self.assertEqual(f3["src_flows_60s"], 2.0)
        self.assertEqual(f3["src_unique_dst_ports_60s"], 1.0)
        self.assertEqual(f3["src_same_dport_flows_60s"], 2.0)

        # max_hosts=2 LRU bound
        tracker.record_and_compute({"src_ip": "10.0.0.2", "dst_ip": "10.0.1.1", "dst_port": 22, "bytes": 44}, timestamp=171.0)
        tracker.record_and_compute({"src_ip": "10.0.0.3", "dst_ip": "10.0.1.1", "dst_port": 22, "bytes": 44}, timestamp=172.0)
        self.assertEqual(len(tracker._hosts), 2)
        self.assertNotIn("10.0.0.1", tracker._hosts)

    def test_sliding_window_tracker_out_of_order_causality(self):
        tracker = SlidingWindowTracker(window_seconds=60.0)
        tracker.record_and_compute(
            {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "dst_port": 80, "bytes": 50, "flag_syn": 1},
            timestamp=200.0,
        )
        delayed = tracker.record_and_compute(
            {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "dst_port": 81, "bytes": 50, "flag_syn": 1},
            timestamp=150.0,
        )
        self.assertEqual(delayed["src_flows_60s"], 1.0)
        self.assertEqual(delayed["src_unique_dst_ports_60s"], 1.0)


if __name__ == "__main__":
    unittest.main()
