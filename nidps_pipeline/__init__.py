"""Portable ML-Based NIDPS Pipeline with Role-Aware XAI (LightGBM + Isolation Forest)."""
import sys
from pathlib import Path

_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)

try:
    from .predictor import NIDPSPipeline, SlidingWindowTracker, preprocess_raw_flows
except ImportError:
    from predictor import NIDPSPipeline, SlidingWindowTracker, preprocess_raw_flows

__all__ = ["NIDPSPipeline", "SlidingWindowTracker", "preprocess_raw_flows"]
