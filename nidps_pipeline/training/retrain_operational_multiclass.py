"""Retrain Operational Model 1B as a 4-Class Attack-Only LightGBM (Option 1)
with 45 features (33 base + 8 causal 60s window + 4 service groups),
macro-F1 early stopping, and Temperature-Scaled + Multiplier + Confidence-Gate decision.
Lateral Movement (class 5) is handled by the Stage 2A deterministic SMB/WinRM/AD rule layer.
"""
import gc
import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_THIS_DIR = str(Path(__file__).resolve().parent)
_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
for _p in (_THIS_DIR, _PIPELINE_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
import shap
from scipy.optimize import minimize_scalar
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score

try:
    from .attack_data_extractor import extract_attack_datasets
    from .config import (
        ATTACK_ML_CLASS_IDS,
        BEHAVIORAL_MULTICLASS_FEATURES,
        CLASS_NAMES,
        DATA_DIR,
        MODELS_DIR,
        OPERATIONAL_MULTICLASS_FEATURES,
        RANDOM_SEED,
    )
except ImportError:
    from attack_data_extractor import extract_attack_datasets
    from config import (
        ATTACK_ML_CLASS_IDS,
        BEHAVIORAL_MULTICLASS_FEATURES,
        CLASS_NAMES,
        DATA_DIR,
        MODELS_DIR,
        OPERATIONAL_MULTICLASS_FEATURES,
        RANDOM_SEED,
    )


MODEL_PATH = MODELS_DIR / "lgbm_multiclass_operational.joblib"
METRICS_PATH = MODELS_DIR / "metrics_summary.json"
TRIALS_PATH = MODELS_DIR / "automl_trials.json"
THRESHOLDS_PATH = MODELS_DIR / "pipeline_thresholds.json"
ALPHA_CANDIDATES = (0.25, 0.35, 0.50)
DECISION_RULE_NAME = "TempCal + Per-Class Multipliers + Confidence Gate + Stage 2A Lateral Rule"
DECISION_RULE_SHORT = "TempCal+Thresh"
N_ML_CLASSES = len(ATTACK_ML_CLASS_IDS)


def _class_weighted_rows(y: np.ndarray, base_weight: np.ndarray, alpha: float) -> np.ndarray:
    """Compute tempered inverse-frequency weights for the 4 ML attack classes (1..4)."""
    if y.ndim != 1 or base_weight.ndim != 1 or len(y) != len(base_weight):
        raise ValueError("Labels and flow weights must be aligned one-dimensional arrays.")
    if len(y) == 0 or not np.isfinite(base_weight).all() or (base_weight <= 0).any():
        raise ValueError("Training labels and positive finite flow weights are required.")
    if not 0.0 <= alpha <= 1.0:
        raise ValueError("Class-weight alpha must be between 0 and 1.")

    y_idx = y - 1
    if (y_idx < 0).any() or (y_idx >= N_ML_CLASSES).any():
        raise ValueError("Attack-only 4-class labels must be in {1, 2, 3, 4}.")

    totals = np.bincount(y_idx, weights=base_weight, minlength=N_ML_CLASSES)
    if len(totals) != N_ML_CLASSES or (totals <= 0).any():
        raise ValueError("All four ML attack classes must be represented in the training data.")
    total = float(totals.sum())
    multipliers = np.minimum((total / (float(N_ML_CLASSES) * totals)) ** alpha, 50.0)
    return (base_weight * multipliers[y_idx]).astype(np.float32)


def _balance_attack_train(df: pd.DataFrame, max_recon_rows: int = 1_000_000) -> pd.DataFrame:
    """Keep 100% of rare ML classes (2..4) and undersample reconnaissance (1) to a bounded budget."""
    rare = df[df["label_multiclass"].isin([2, 3, 4])].copy()
    recon = df[df["label_multiclass"] == 1].sort_values("flow_weight", ascending=False)
    if len(recon) > max_recon_rows:
        orig_total_w = float(recon["flow_weight"].sum())
        n_top = int(max_recon_rows * 0.65)
        top_df = recon.iloc[:n_top].copy()
        tail_pool = recon.iloc[n_top:]
        n_tail = max_recon_rows - n_top
        tail_df = tail_pool.sample(n=n_tail, random_state=RANDOM_SEED + 1).copy()
        tail_scale = float(tail_pool["flow_weight"].sum()) / max(float(tail_df["flow_weight"].sum()), 1.0)
        tail_df["flow_weight"] = tail_df["flow_weight"] * tail_scale
        recon_bal = pd.concat([top_df, tail_df], ignore_index=True)
        recon_bal["flow_weight"] = recon_bal["flow_weight"] * (orig_total_w / float(recon_bal["flow_weight"].sum()))
    else:
        recon_bal = recon.copy()

    out = pd.concat([rare, recon_bal], ignore_index=True)
    return out.sample(frac=1.0, random_state=RANDOM_SEED).reset_index(drop=True)


def _load_attack_split(name: str, required_features: List[str], ml_only: bool = True) -> pd.DataFrame:
    path = DATA_DIR / f"attack_{name}.parquet"
    if not path.is_file():
        raise FileNotFoundError(f"Required attack {name} split is missing: {path}")
    frame = pd.read_parquet(path)
    required = set(required_features) | {"label_multiclass", "flow_weight"}
    missing = required.difference(frame.columns)
    if missing:
        raise ValueError(f"attack_{name} split is missing required columns: {sorted(missing)}")
    if ml_only:
        frame = frame[frame["label_multiclass"].isin(ATTACK_ML_CLASS_IDS)].reset_index(drop=True)
    if frame.empty:
        raise ValueError(f"attack_{name} split contains no rows.")
    return frame


def _weighted_4class_stats(y_idx: np.ndarray, pred_idx: np.ndarray, w: np.ndarray) -> Tuple[float, float, float]:
    total = max(float(np.sum(w)), 1.0)
    f1s, recs, fprs = [], [], []
    for c in range(N_ML_CLASSES):
        true_c = y_idx == c
        pred_c = pred_idx == c
        tp = float(np.sum(w[true_c & pred_c]))
        fp = float(np.sum(w[(~true_c) & pred_c]))
        fn = float(np.sum(w[true_c & (~pred_c)]))
        sup = tp + fn
        tn = total - sup - fp
        denom = 2.0 * tp + fp + fn
        f1s.append((2.0 * tp / denom) if denom > 0.0 else 0.0)
        recs.append((tp / sup) if sup > 0.0 else 0.0)
        fprs.append((fp / max(fp + tn, 1.0)))
    return float(np.mean(f1s)), float(np.mean(recs)), float(np.mean(fprs))


def _weighted_4class_macro_f1(y_idx: np.ndarray, pred_idx: np.ndarray, w: np.ndarray) -> float:
    macro_f1, _, _ = _weighted_4class_stats(y_idx, pred_idx, w)
    return macro_f1


def _make_lgbm_macro_f1_eval(w_val: np.ndarray):
    def _eval(y_true: np.ndarray, y_pred: np.ndarray):
        arr = np.asarray(y_pred)
        if arr.ndim == 1:
            arr = (
                arr.reshape(len(y_true), N_ML_CLASSES, order="F")
                if len(arr) == len(y_true) * N_ML_CLASSES
                else arr.reshape(len(y_true), -1)
            )
        pred_idx = np.argmax(arr, axis=1)
        score = _weighted_4class_macro_f1(y_true.astype(np.int32), pred_idx, w_val)
        return "macro_f1", score, True

    return _eval


def apply_temperature(probs: np.ndarray, temperature: float) -> np.ndarray:
    """Apply temperature scaling to probability matrix (N, 4)."""
    p = np.clip(np.asarray(probs, dtype=np.float64), 1e-12, 1.0)
    log_p = np.log(p) / float(temperature)
    log_p -= np.max(log_p, axis=1, keepdims=True)
    exp_p = np.exp(log_p)
    return exp_p / np.sum(exp_p, axis=1, keepdims=True)


def calibrate_temperature(probs: np.ndarray, y_true: np.ndarray, w: np.ndarray) -> float:
    """Fit scalar temperature T on validation probabilities minimizing weighted log-loss."""
    y_idx = np.asarray(y_true, dtype=np.int32) - 1
    p = np.clip(np.asarray(probs, dtype=np.float64), 1e-12, 1.0)
    log_p = np.log(p)
    w_arr = np.asarray(w, dtype=np.float64)
    w_sum = max(float(w_arr.sum()), 1.0)
    row_idx = np.arange(len(y_idx))

    def _loss(temp: float) -> float:
        scaled = log_p / temp
        scaled -= np.max(scaled, axis=1, keepdims=True)
        lse = np.log(np.sum(np.exp(scaled), axis=1))
        nll = lse - scaled[row_idx, y_idx]
        return float(np.sum(nll * w_arr) / w_sum)

    res = minimize_scalar(_loss, bounds=(0.3, 3.0), method="bounded")
    return round(float(res.x), 6)


def optimize_class_multipliers(cal_probs: np.ndarray, y_true: np.ndarray, w: np.ndarray) -> List[float]:
    """Coordinate ascent on 4 class multipliers maximizing balanced Val score (F1 + Recall - FPR)."""
    y_idx = np.asarray(y_true, dtype=np.int32) - 1
    w_arr = np.asarray(w, dtype=np.float64)
    mult = np.ones(N_ML_CLASSES, dtype=np.float64)
    mult[1] = 2.0

    def _score(m_vec: np.ndarray) -> float:
        pred_idx = np.argmax(cal_probs * m_vec, axis=1)
        mf1, mrec, mfpr = _weighted_4class_stats(y_idx, pred_idx, w_arr)
        return 0.75 * mf1 + 0.25 * mrec - 0.15 * mfpr

    best_score = _score(mult)
    grids = {
        1: np.geomspace(1.5, 4.5, 19),
        2: np.geomspace(0.35, 3.0, 25),
        3: np.geomspace(0.35, 3.0, 25),
    }
    for _ in range(3):
        improved = False
        for c in (1, 2, 3):
            best_c = mult[c]
            for cand in grids[c]:
                trial_mult = mult.copy()
                trial_mult[c] = cand
                sc = _score(trial_mult)
                if sc > best_score + 1e-6:
                    best_score = sc
                    best_c = cand
                    improved = True
            mult[c] = best_c
        if not improved:
            break

    return [round(float(x), 6) for x in mult]


def select_confidence_threshold(
    cal_probs: np.ndarray,
    multipliers: List[float],
    y_true: np.ndarray,
    w: np.ndarray,
    max_abstention_rate: float = 0.02,
) -> float:
    """Select confidence gate threshold keeping Val abstention <= 2% while improving classified macro-F1."""
    y_idx = np.asarray(y_true, dtype=np.int32) - 1
    w_arr = np.asarray(w, dtype=np.float64)
    total_w = max(float(w_arr.sum()), 1.0)
    max_conf = np.max(cal_probs, axis=1)
    pred_idx = np.argmax(cal_probs * np.asarray(multipliers, dtype=np.float64), axis=1)

    base_f1 = _weighted_4class_macro_f1(y_idx, pred_idx, w_arr)
    best_thresh = 0.35
    best_f1 = base_f1
    for thresh in (0.30, 0.35, 0.40, 0.45, 0.50):
        keep = max_conf >= thresh
        abstain_rate = float(np.sum(w_arr[~keep])) / total_w
        if abstain_rate > max_abstention_rate or not keep.any():
            continue
        f1 = _weighted_4class_macro_f1(y_idx[keep], pred_idx[keep], w_arr[keep])
        if f1 >= best_f1:
            best_f1 = f1
            best_thresh = thresh
    return float(best_thresh)


def apply_calibrated_decision(
    raw_probs: np.ndarray,
    temperature: float,
    multipliers: List[float],
    confidence_threshold: float,
) -> Tuple[np.ndarray, np.ndarray]:
    """Apply Temperature Scaling + Per-Class Multipliers + Confidence Gate (replaces argmax)."""
    cal_probs = apply_temperature(raw_probs, temperature)
    mult = np.asarray(multipliers, dtype=np.float64)
    idx = np.argmax(cal_probs * mult, axis=1)
    class_ids = np.asarray(ATTACK_ML_CLASS_IDS, dtype=np.int32)[idx]
    max_conf = np.max(cal_probs, axis=1)
    gated_ids = np.where(max_conf < float(confidence_threshold), -2, class_ids)
    return gated_ids, cal_probs


def _weighted_4class_metrics(
    y_true: np.ndarray,
    raw_probs: np.ndarray,
    w: np.ndarray,
    temperature: float = 1.0,
    multipliers: Optional[List[float]] = None,
    confidence_threshold: float = 0.0,
) -> dict:
    mult = multipliers if multipliers is not None else [1.0] * N_ML_CLASSES
    gated_ids, cal_probs = apply_calibrated_decision(raw_probs, temperature, mult, confidence_threshold)
    forced_ids = np.asarray(ATTACK_ML_CLASS_IDS, dtype=np.int32)[
        np.argmax(cal_probs * np.asarray(mult, dtype=np.float64), axis=1)
    ]

    cm_raw = confusion_matrix(y_true, forced_ids, labels=ATTACK_ML_CLASS_IDS, sample_weight=w)
    cm = [[int(round(x)) for x in row] for row in cm_raw]
    cm_arr = np.array(cm, dtype=np.float64)
    total = cm_arr.sum()
    acc = np.trace(cm_arr) / max(total, 1.0)

    per_class = {}
    precs, recs, f1s, supports, pr_aucs, fprs = [], [], [], [], [], []
    for i, cid in enumerate(ATTACK_ML_CLASS_IDS):
        tp = cm_arr[i, i]
        sup = cm_arr[i, :].sum()
        pred_tot = cm_arr[:, i].sum()
        fp = pred_tot - tp
        tn = total - sup - fp
        fpr_c = fp / max(fp + tn, 1.0)
        p = tp / max(pred_tot, 1.0)
        r = tp / max(sup, 1.0)
        f = 2 * p * r / max(p + r, 1e-12)
        try:
            pr_auc_c = float(average_precision_score((y_true == cid).astype(int), cal_probs[:, i], sample_weight=w))
        except ValueError:
            pr_auc_c = 0.0
        precs.append(p)
        recs.append(r)
        f1s.append(f)
        supports.append(sup)
        pr_aucs.append(pr_auc_c)
        fprs.append(fpr_c)
        per_class[CLASS_NAMES[cid]] = {
            "precision": round(float(p), 6),
            "recall": round(float(r), 6),
            "f1": round(float(f), 6),
            "pr_auc": round(float(pr_auc_c), 6),
            "fpr": round(float(fpr_c), 6),
            "support": int(round(sup)),
        }

    sup_arr = np.array(supports, dtype=np.float64)
    wf1 = float(np.sum(np.array(f1s) * sup_arr) / max(sup_arr.sum(), 1.0))
    wfpr = float(np.sum(np.array(fprs) * sup_arr) / max(sup_arr.sum(), 1.0))
    try:
        macro_auc = round(
            float(roc_auc_score(y_true, cal_probs, multi_class="ovr", average="macro", labels=ATTACK_ML_CLASS_IDS, sample_weight=w)),
            6,
        )
    except ValueError:
        macro_auc = None

    abstain_mask = gated_ids == -2
    abstain_w = float(np.sum(w[abstain_mask]))
    abstain_rate = abstain_w / max(float(np.sum(w)), 1.0)
    kept = ~abstain_mask
    if kept.any():
        gated_acc = float(np.sum(w[kept & (gated_ids == y_true)]) / max(float(np.sum(w[kept])), 1.0))
        gated_macro_f1 = _weighted_4class_macro_f1(
            y_true[kept].astype(np.int32) - 1,
            gated_ids[kept].astype(np.int32) - 1,
            w[kept],
        )
    else:
        gated_acc = 0.0
        gated_macro_f1 = 0.0

    return {
        "total_flows": int(round(total)),
        "accuracy": round(float(acc), 6),
        "macro_precision": round(float(np.mean(precs)), 6),
        "macro_recall": round(float(np.mean(recs)), 6),
        "macro_f1": round(float(np.mean(f1s)), 6),
        "weighted_f1": round(wf1, 6),
        "macro_roc_auc_ovr": macro_auc,
        "macro_pr_auc": round(float(np.mean(pr_aucs)), 6),
        "macro_fpr": round(float(np.mean(fprs)), 6),
        "weighted_fpr": round(wfpr, 6),
        "per_class": per_class,
        "confusion_matrix": cm,
        "confidence_gate": {
            "abstention_rate": round(float(abstain_rate), 6),
            "abstained_flows": int(round(abstain_w)),
            "gated_accuracy": round(float(gated_acc), 6),
            "gated_macro_f1": round(float(gated_macro_f1), 6),
        },
    }


def _train_4class_candidate(
    X_tr: pd.DataFrame,
    y_tr: np.ndarray,
    sample_weight: np.ndarray,
    X_val: pd.DataFrame,
    y_val: np.ndarray,
    w_val: np.ndarray,
    params: dict,
) -> lgb.LGBMClassifier:
    model = lgb.LGBMClassifier(**params)
    model.fit(
        X_tr,
        y_tr,
        sample_weight=sample_weight,
        eval_set=[(X_val, y_val)],
        eval_sample_weight=[w_val],
        eval_metric=_make_lgbm_macro_f1_eval(w_val),
        callbacks=[lgb.early_stopping(60, first_metric_only=True, verbose=False)],
    )
    return model


def _compute_top_shap(model: lgb.LGBMClassifier, test_df: pd.DataFrame, features: List[str]) -> List[dict]:
    parts = []
    for cid in ATTACK_ML_CLASS_IDS:
        sub = test_df[test_df["label_multiclass"] == cid]
        parts.append(sub.sample(n=min(1000, len(sub)), random_state=RANDOM_SEED + cid))
    sample_df = pd.concat(parts, ignore_index=True)
    X_s = sample_df[features].astype(np.float32)
    explainer = shap.TreeExplainer(model)
    vals = explainer.shap_values(X_s)
    if isinstance(vals, list):
        mean_abs = np.mean([np.abs(np.asarray(v)).mean(axis=0) for v in vals], axis=0)
    else:
        arr = np.abs(np.asarray(vals))
        mean_abs = arr.mean(axis=(0, 2)) if arr.ndim == 3 else arr.mean(axis=0)
    ranked = sorted(zip(features, mean_abs.tolist()), key=lambda x: x[1], reverse=True)
    return [{"feature": f, "mean_abs_shap": round(float(v), 5)} for f, v in ranked[:15]]


def _audit_lateral_rule() -> dict:
    """Measure Stage 2A deterministic SMB/WinRM/AD rule coverage on lateral-movement flows."""
    audit = {}
    for sp in ("train", "val", "test"):
        df = _load_attack_split(sp, OPERATIONAL_MULTICLASS_FEATURES, ml_only=False)
        lm = df[df["label_multiclass"] == 5]
        other = df[df["label_multiclass"] != 5]
        lm_total = int(round(float(lm["flow_weight"].sum())))
        lm_matched = int(round(float(lm.loc[lm["is_smb_lateral_port"] == 1, "flow_weight"].sum())))
        other_total = int(round(float(other["flow_weight"].sum())))
        other_fp = int(round(float(other.loc[other["is_smb_lateral_port"] == 1, "flow_weight"].sum())))
        audit[sp] = {
            "lateral_total_flows": lm_total,
            "lateral_rule_matched": lm_matched,
            "lateral_rule_recall": round(lm_matched / max(lm_total, 1), 6),
            "non_lateral_attack_fp": other_fp,
            "non_lateral_attack_fpr": round(other_fp / max(other_total, 1), 6),
        }
    return audit


def retrain_operational_multiclass() -> dict:
    started = time.time()
    extract_meta = extract_attack_datasets(force=False)

    train_full = _load_attack_split("train", OPERATIONAL_MULTICLASS_FEATURES, ml_only=True)
    train_df = _balance_attack_train(train_full, max_recon_rows=1_000_000)
    del train_full
    gc.collect()

    val_df = _load_attack_split("val", OPERATIONAL_MULTICLASS_FEATURES, ml_only=True)

    y_train = train_df["label_multiclass"].to_numpy(dtype=np.int32)
    w_train = train_df["flow_weight"].to_numpy(dtype=np.float64)
    y_val = val_df["label_multiclass"].to_numpy(dtype=np.int32)
    w_val = val_df["flow_weight"].to_numpy(dtype=np.float64)

    train_class_rows = {str(cid): int(np.count_nonzero(y_train == cid)) for cid in ATTACK_ML_CLASS_IDS}
    print(f"[4-Class Model 1B] Balanced train rows by class: {train_class_rows}", flush=True)

    X_train = train_df[OPERATIONAL_MULTICLASS_FEATURES].astype(np.float32)
    X_val = val_df[OPERATIONAL_MULTICLASS_FEATURES].astype(np.float32)

    base_params = {
        "objective": "multiclass",
        "num_class": N_ML_CLASSES,
        "metric": "None",
        "boosting_type": "gbdt",
        "n_estimators": 1000,
        "learning_rate": 0.03,
        "num_leaves": 95,
        "max_depth": 10,
        "min_child_samples": 40,
        "subsample": 0.8,
        "subsample_freq": 1,
        "colsample_bytree": 0.70,
        "reg_alpha": 0.5,
        "reg_lambda": 3.0,
        "n_jobs": -1,
        "random_state": RANDOM_SEED,
        "verbose": -1,
    }

    trials = []
    selected_model = None
    selected_alpha = None
    selected_val_f1 = -1.0
    selected_val_probs = None

    for alpha in ALPHA_CANDIDATES:
        print(f"[4-Class Model 1B] Training on {len(train_df):,} rows (alpha={alpha:.2f})...", flush=True)
        sw = _class_weighted_rows(y_train, w_train, alpha)
        fit_t0 = time.time()
        model = _train_4class_candidate(X_train, y_train, sw, X_val, y_val, w_val, base_params)
        val_probs = model.predict_proba(X_val)
        raw_val_metrics = _weighted_4class_metrics(y_val, val_probs, w_val)
        trials.append({
            "weight_alpha": alpha,
            "best_iteration": int(model.best_iteration_),
            "validation_raw": raw_val_metrics,
            "fit_seconds": round(time.time() - fit_t0, 2),
        })
        print(
            f"  alpha={alpha:.2f} -> val macro-F1={raw_val_metrics['macro_f1']:.4f}, "
            f"macro-recall={raw_val_metrics['macro_recall']:.4f}, "
            f"best_iter={model.best_iteration_}",
            flush=True,
        )
        if raw_val_metrics["macro_f1"] > selected_val_f1:
            selected_val_f1 = raw_val_metrics["macro_f1"]
            selected_model = model
            selected_alpha = alpha
            selected_val_probs = val_probs
        del model
        gc.collect()

    if selected_model is None or selected_alpha is None or selected_val_probs is None:
        raise RuntimeError("No 4-class candidate completed validation.")

    # Calibrate Temperature + Per-Class Multipliers + Confidence Gate strictly on Validation
    temperature = calibrate_temperature(selected_val_probs, y_val, w_val)
    cal_val_probs = apply_temperature(selected_val_probs, temperature)
    multipliers = optimize_class_multipliers(cal_val_probs, y_val, w_val)
    conf_thresh = select_confidence_threshold(cal_val_probs, multipliers, y_val, w_val)
    print(
        f"[4-Class Model 1B] Calibrated on Val: T={temperature:.4f}, "
        f"multipliers={multipliers}, conf_thresh={conf_thresh:.2f}",
        flush=True,
    )

    train_probs = selected_model.predict_proba(X_train)
    train_metrics = _weighted_4class_metrics(y_train, train_probs, w_train, temperature, multipliers, conf_thresh)
    val_metrics = _weighted_4class_metrics(y_val, selected_val_probs, w_val, temperature, multipliers, conf_thresh)
    del train_probs, selected_val_probs, cal_val_probs
    gc.collect()

    # Behavioral-only 4-class ablation (41 features, zero service-group flags)
    print("[4-Class Model 1B] Training Behavioral-Window Ablation (41 features, zero service flags)...", flush=True)
    sw_best = _class_weighted_rows(y_train, w_train, selected_alpha)
    beh_model = _train_4class_candidate(
        train_df[BEHAVIORAL_MULTICLASS_FEATURES].astype(np.float32),
        y_train,
        sw_best,
        val_df[BEHAVIORAL_MULTICLASS_FEATURES].astype(np.float32),
        y_val,
        w_val,
        base_params,
    )
    beh_val_probs = beh_model.predict_proba(val_df[BEHAVIORAL_MULTICLASS_FEATURES].astype(np.float32))
    beh_temp = calibrate_temperature(beh_val_probs, y_val, w_val)
    beh_mult = optimize_class_multipliers(apply_temperature(beh_val_probs, beh_temp), y_val, w_val)
    beh_val_metrics = _weighted_4class_metrics(y_val, beh_val_probs, w_val, beh_temp, beh_mult, 0.0)
    del beh_val_probs, train_df, X_train, val_df, X_val, y_train, w_train, y_val, w_val
    gc.collect()

    # Final evaluation on untouched temporal attack_test.parquet (classes 1..4)
    print("[4-Class Model 1B] Evaluating on untouched attack_test.parquet (classes 1..4)...", flush=True)
    test_df = _load_attack_split("test", OPERATIONAL_MULTICLASS_FEATURES, ml_only=True)
    y_test = test_df["label_multiclass"].to_numpy(dtype=np.int32)
    w_test = test_df["flow_weight"].to_numpy(dtype=np.float64)
    X_test = test_df[OPERATIONAL_MULTICLASS_FEATURES].astype(np.float32)

    t_inf0 = time.perf_counter()
    test_probs = selected_model.predict_proba(X_test)
    inf_sec = time.perf_counter() - t_inf0
    test_metrics = _weighted_4class_metrics(y_test, test_probs, w_test, temperature, multipliers, conf_thresh)

    beh_test_probs = beh_model.predict_proba(test_df[BEHAVIORAL_MULTICLASS_FEATURES].astype(np.float32))
    beh_test_metrics = _weighted_4class_metrics(y_test, beh_test_probs, w_test, beh_temp, beh_mult, 0.0)

    top_shap = _compute_top_shap(selected_model, test_df, OPERATIONAL_MULTICLASS_FEATURES)
    lateral_audit = _audit_lateral_rule()
    del test_probs, beh_test_probs, test_df, X_test, y_test, w_test, beh_model
    gc.collect()

    new_mc_metrics = {
        "model_scope": "4_CLASS_ATTACK_ONLY_PLUS_LATERAL_RULE",
        "attack_classes": ATTACK_ML_CLASS_IDS,
        "feature_count": len(OPERATIONAL_MULTICLASS_FEATURES),
        "decision_rule": DECISION_RULE_NAME,
        "decision_rule_short": DECISION_RULE_SHORT,
        "calibration": {
            "temperature": temperature,
            "class_multipliers": multipliers,
            "confidence_threshold": conf_thresh,
        },
        "best_params": {**base_params, "weight_alpha": selected_alpha},
        "best_iteration": int(selected_model.best_iteration_),
        "class_weight_alpha": selected_alpha,
        "train_seconds": round(time.time() - started, 2),
        "test_inference_seconds": round(inf_sec, 3),
        "training_mode": "BALANCED_RECON_FULL_RARE_4CLASS",
        "training_extracted_rows": int(sum(train_class_rows.values())),
        "training_class_extracted_rows": train_class_rows,
        "training_class_represented_flows": {
            str(cid): int(extract_meta["train"]["class_counts"][str(cid)])
            for cid in ATTACK_ML_CLASS_IDS
        },
        "train": train_metrics,
        "val": val_metrics,
        "test": test_metrics,
        "behavioral_window_ablation": {
            "feature_count": len(BEHAVIORAL_MULTICLASS_FEATURES),
            "val": beh_val_metrics,
            "test": beh_test_metrics,
        },
        "lateral_movement_rule_audit": lateral_audit,
        "top_shap_features": top_shap,
    }

    metrics_data = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    metrics_data["lgbm_multiclass_operational"] = new_mc_metrics

    thresholds_data = json.loads(THRESHOLDS_PATH.read_text(encoding="utf-8"))
    thresholds_data.update({
        "multiclass_features": OPERATIONAL_MULTICLASS_FEATURES,
        "multiclass_attack_classes": ATTACK_ML_CLASS_IDS,
        "lateral_movement_rule_enabled": True,
        "multiclass_decision_rule": DECISION_RULE_NAME,
        "multiclass_temperature": temperature,
        "multiclass_class_multipliers": multipliers,
        "multiclass_confidence_threshold": conf_thresh,
    })

    trials_data = json.loads(TRIALS_PATH.read_text(encoding="utf-8"))
    trials_data["lgbm_multiclass_4class_option1"] = trials

    model_pending = MODELS_DIR / "lgbm_multiclass_operational.pending.joblib"
    metrics_pending = MODELS_DIR / "metrics_summary.pending.json"
    thresh_pending = MODELS_DIR / "pipeline_thresholds.pending.json"
    trials_pending = MODELS_DIR / "automl_trials.pending.json"

    joblib.dump(selected_model, model_pending, compress=3)
    metrics_pending.write_text(json.dumps(metrics_data, indent=2), encoding="utf-8")
    thresh_pending.write_text(json.dumps(thresholds_data, indent=2), encoding="utf-8")
    trials_pending.write_text(json.dumps(trials_data, indent=2), encoding="utf-8")

    model_pending.replace(MODEL_PATH)
    metrics_pending.replace(METRICS_PATH)
    thresh_pending.replace(THRESHOLDS_PATH)
    trials_pending.replace(TRIALS_PATH)

    print(
        f"[4-Class Model 1B] DONE! alpha={selected_alpha:.2f}, best_iter={selected_model.best_iteration_} | "
        f"Test Acc={test_metrics['accuracy']:.4f}, Macro-F1={test_metrics['macro_f1']:.4f}, "
        f"Macro-Recall={test_metrics['macro_recall']:.4f}, Macro-Prec={test_metrics['macro_precision']:.4f}, "
        f"Macro PR-AUC={test_metrics['macro_pr_auc']:.4f}, Macro FPR={test_metrics['macro_fpr']:.4f}",
        flush=True,
    )
    return new_mc_metrics


if __name__ == "__main__":
    retrain_operational_multiclass()
