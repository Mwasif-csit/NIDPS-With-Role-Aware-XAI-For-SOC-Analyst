import unittest

import numpy as np

from nidps_pipeline.training.retrain_operational_multiclass import (
    _class_weighted_rows,
    apply_calibrated_decision,
    calibrate_temperature,
    optimize_class_multipliers,
)


class OperationalMulticlassRetrainTests(unittest.TestCase):
    def test_zero_alpha_preserves_flow_weights(self):
        labels = np.repeat(np.arange(1, 5), 2)
        weights = np.arange(1, 9, dtype=np.float64)

        result = _class_weighted_rows(labels, weights, 0.0)

        np.testing.assert_array_equal(result, weights.astype(np.float32))

    def test_rare_class_receives_higher_weight_than_common_class(self):
        labels = np.array([1] * 60 + [2] * 30 + [3] * 20 + [4] * 5)
        weights = np.ones(len(labels), dtype=np.float64)

        result = _class_weighted_rows(labels, weights, 0.35)

        self.assertGreater(result[labels == 4][0], result[labels == 1][0])
        self.assertTrue(np.isfinite(result).all())

    def test_weighting_rejects_missing_classes_and_invalid_alpha(self):
        with self.assertRaisesRegex(ValueError, "All four ML attack classes"):
            _class_weighted_rows(np.array([1, 2]), np.ones(2), 0.35)
        with self.assertRaisesRegex(ValueError, "between 0 and 1"):
            _class_weighted_rows(np.arange(1, 5), np.ones(4), 1.1)

    def test_calibration_multipliers_and_confidence_gate(self):
        probs = np.array([
            [0.75, 0.15, 0.05, 0.05],
            [0.30, 0.25, 0.25, 0.20],
            [0.10, 0.10, 0.70, 0.10],
        ])
        y_true = np.array([1, 2, 3], dtype=np.int32)
        w = np.ones(3, dtype=np.float64)

        temp = calibrate_temperature(probs, y_true, w)
        self.assertGreaterEqual(temp, 0.3)
        self.assertLessEqual(temp, 3.0)

        mult = optimize_class_multipliers(probs, y_true, w)
        self.assertEqual(len(mult), 4)

        gated, cal_probs = apply_calibrated_decision(probs, 1.0, [1.0] * 4, 0.45)
        self.assertEqual(int(gated[0]), 1)
        self.assertEqual(int(gated[1]), -2)
        self.assertEqual(int(gated[2]), 3)
        np.testing.assert_allclose(cal_probs.sum(axis=1), np.ones(3), atol=1e-6)


if __name__ == "__main__":
    unittest.main()
