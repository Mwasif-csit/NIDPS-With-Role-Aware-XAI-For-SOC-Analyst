"""
Evaluate the trained operational NIDPS models on the held-out test parquet datasets
and emit a schema-v1 model validation & calibration report for Layer 6 readiness.

By default, the report is written with ``approval.status = "pending_human_review"``
so an operator can inspect the real metrics before explicitly signing off.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from config import ATTACK_ML_CLASS_IDS, ATTACK_ML_CLASS_NAMES, CLASS_NAMES, DATA_DIR, MODELS_DIR
from predictor import NIDPSPipeline


ARTIFACT_FILENAMES = (
    "lgbm_binary_operational.joblib",
    "lgbm_multiclass_operational.joblib",
    "isoforest_benign_only.joblib",
    "isoforest_scaler.joblib",
    "pipeline_thresholds.json",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def expected_calibration_error(y_true: np.ndarray, probs: np.ndarray, n_bins: int = 10) -> float:
    """Compute standard 10-bin Expected Calibration Error (ECE) in [0, 1]."""
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = float(len(y_true))
    if n <= 0:
        return 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (probs >= lo) & (probs <= hi)
        else:
            mask = (probs >= lo) & (probs < hi)
        cnt = int(np.sum(mask))
        if cnt == 0:
            continue
        acc = float(np.mean(y_true[mask]))
        conf = float(np.mean(probs[mask]))
        ece += (cnt / n) * abs(acc - conf)
    return round(float(ece), 6)


def evaluate_release(
    models_dir: Path = MODELS_DIR,
    binary_test_path: Path = DATA_DIR / "test.parquet",
    attack_test_path: Path = DATA_DIR / "attack_test.parquet",
    release_id: str = "",
    approve_reviewer: str = "",
) -> Dict[str, Any]:
    pipe = NIDPSPipeline(models_dir=models_dir, enable_xai=False, enable_window_state=False)

    artifacts = {
        name: sha256_file(models_dir / name)
        for name in ARTIFACT_FILENAMES
        if (models_dir / name).is_file()
    }

    # 1. Binary evaluation & calibration on held-out test.parquet
    bin_cols = list(dict.fromkeys(list(pipe.op_features) + ["label_binary"]))
    df_bin = pd.read_parquet(binary_test_path, columns=bin_cols)
    y_bin = df_bin["label_binary"].to_numpy(dtype=np.int32)
    X_bin = df_bin[pipe.op_features].astype(np.float32)
    probs_bin = pipe.lgbm_binary.predict_proba(X_bin)[:, 1]
    preds_bin = (probs_bin >= pipe.bin_thresh).astype(np.int32)

    neg_mask = y_bin == 0
    fp = int(np.sum((preds_bin == 1) & neg_mask))
    tn_fp = int(np.sum(neg_mask))
    fpr = round(float(fp / max(1, tn_fp)), 6)
    bin_recall = round(float(recall_score(y_bin, preds_bin, zero_division=0)), 6)
    bin_precision = round(float(precision_score(y_bin, preds_bin, zero_division=0)), 6)
    ece = expected_calibration_error(y_bin, probs_bin, n_bins=10)

    # 2. Multiclass evaluation on held-out attack_test.parquet (ML-classified attack classes)
    mc_cols = list(dict.fromkeys(list(pipe.mc_features) + ["label_multiclass"]))
    df_atk = pd.read_parquet(attack_test_path, columns=mc_cols)
    df_atk = df_atk[df_atk["label_multiclass"].isin(ATTACK_ML_CLASS_IDS)].copy()
    y_mc = df_atk["label_multiclass"].to_numpy(dtype=np.int32)
    X_mc = df_atk[pipe.mc_features].astype(np.float32)
    mc_probs = pipe.lgbm_multiclass.predict_proba(X_mc)
    mc_preds, _ = pipe._apply_mc_decision_batch(mc_probs)

    # Map any gated (-2) predictions safely outside valid class IDs for recall/F1 calculation
    macro_f1 = round(
        float(f1_score(y_mc, mc_preds, labels=ATTACK_ML_CLASS_IDS, average="macro", zero_division=0)),
        6,
    )
    recalls = recall_score(y_mc, mc_preds, labels=ATTACK_ML_CLASS_IDS, average=None, zero_division=0)
    per_class_recall = {
        CLASS_NAMES[cid]: round(float(rec), 6)
        for cid, rec in zip(ATTACK_ML_CLASS_IDS, recalls)
    }

    now_utc = datetime.now(timezone.utc)
    now_iso = now_utc.isoformat()
    rel_id = release_id.strip() or f"nidps-operational-{now_utc.strftime('%Y%m%d')}"

    reviewer = approve_reviewer.strip()
    approval = (
        {"status": "approved", "reviewer": reviewer, "approved_at": now_iso}
        if reviewer
        else {"status": "pending_human_review", "reviewer": "", "approved_at": None}
    )

    return {
        "schema_version": 1,
        "release_id": rel_id,
        "evaluated_at": now_iso,
        "model_artifacts": artifacts,
        "dataset": {
            "dataset_id": "cic-heldout-test-parquet",
            "independent_test_set": True,
            "binary_test_rows": int(len(df_bin)),
            "multiclass_test_rows": int(len(df_atk)),
        },
        "metrics": {
            "binary": {
                "false_positive_rate": fpr,
                "recall": bin_recall,
                "precision": bin_precision,
            },
            "multiclass": {
                "macro_f1": macro_f1,
                "per_class_recall": per_class_recall,
            },
            "calibration": {
                "expected_calibration_error": ece,
            },
        },
        "approval": approval,
    }


def main(argv: List[str] | None = None) -> int:
    default_out = Path.home() / "AppData" / "Local" / "DefenseGuard" / "model-validation-report.json"
    parser = argparse.ArgumentParser(description="Evaluate NIDPS model release on held-out test sets.")
    parser.add_argument("--output", type=Path, default=default_out, help="Destination JSON report path")
    parser.add_argument("--release-id", default="", help="Release identifier")
    parser.add_argument(
        "--approve-reviewer",
        default="",
        help="Human reviewer name to sign off approval (omit to keep pending_human_review)",
    )
    args = parser.parse_args(argv)

    report = evaluate_release(
        release_id=args.release_id,
        approve_reviewer=args.approve_reviewer,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote validation report: {args.output}")
    print(json.dumps(report["metrics"], indent=2))
    print("Approval:", json.dumps(report["approval"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
