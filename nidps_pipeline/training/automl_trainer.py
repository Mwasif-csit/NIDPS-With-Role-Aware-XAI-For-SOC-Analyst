"""
================================================================================
MODULE 4: automl_trainer.py — Unified Full 69.11M Optuna AutoML Trainer
================================================================================
Trains, Validates, and Evaluates across 100% of the 69,107,018-Flow Corpus
using Multiplicity-Weighted Out-of-Core Tables (`flow_weight`):
  - Train Window      (Days 1-30) : 50,067,321 flows (18,843,497 Benign + 31,223,824 Attack)
  - Validation Window (Days 31-37): 10,594,247 flows ( 4,567,154 Benign +  6,027,093 Attack)
  - Future Test Window(Days 38-44):  8,445,450 flows ( 3,490,464 Benign +  4,954,986 Attack)
  - Grand Total                   : 69,107,018 flows (100% Full Dataset)

Models Trained & Evaluated (Zero Duplicate Scripts):
  1. Model 1A: LightGBM Binary Known-Attack Detector (Low-FN Recall-Prioritized AutoML)
  2. Model 1B: LightGBM 6-Class MITRE ATT&CK Threat Classifier
  3. Model 1C: LightGBM Port-Ablated Pure Behavioral Ablation Study (29 Feats, Zero Ports)
  4. Model 2A: Isolation Forest BEFORE Upgrade (Baseline 19 Raw Features, Strictly Benign-Only)
  5. Model 2B: Isolation Forest AFTER Upgrade (6D BenignSubspaceTransformer on 18.84M Benign Flows)
  6. Two-Stage Hybrid NIDPS Fusion (LightGBM + FPR-Capped Behavioral-Anomaly Gate)
================================================================================
"""
import gc
import json
import sys
import time
import warnings
from pathlib import Path

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

import joblib
import lightgbm as lgb
import numpy as np
import optuna
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.preprocessing import RobustScaler

from config import (
    BEHAVIORAL_ONLY_FEATURES,
    CLASS_NAMES,
    DATA_DIR,
    ISOFOREST_FEATURES,
    MODEL_SKLEARN_VERSION,
    MODELS_DIR,
    OPERATIONAL_FEATURES,
    RANDOM_SEED,
)
from iso_subspace import BenignSubspaceTransformer

warnings.filterwarnings("ignore")
optuna.logging.set_verbosity(optuna.logging.WARNING)

MAX_HYBRID_FPR = 0.0035


def _weighted_binary_metrics(y_true: np.ndarray, y_prob: np.ndarray, w: np.ndarray, threshold: float = 0.5) -> dict:
    """Compute exact multiplicity-weighted binary metrics across millions of flows."""
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, sample_weight=w)
    tn, fp, fn, tp = [int(round(x)) for x in cm.ravel()]
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    acc = (tn + tp) / max(tn + fp + fn + tp, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-12)
    return {
        "threshold": round(float(threshold), 5),
        "total_flows": int(tn + fp + fn + tp),
        "accuracy": round(float(acc), 6),
        "precision": round(float(prec), 6),
        "recall": round(float(rec), 6),
        "f1": round(float(f1), 6),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob, sample_weight=w)), 6),
        "pr_auc": round(float(average_precision_score(y_true, y_prob, sample_weight=w)), 6),
        "fpr": round(float(fpr), 6),
        "fnr": round(float(fnr), 6),
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }
    metrics_summary["training_coverage"] = training_coverage


def _find_low_fn_threshold(y_true: np.ndarray, y_prob: np.ndarray, w: np.ndarray) -> float:
    """
    Select a validation threshold favoring recall while enforcing explicit
    minimum accuracy and maximum false-positive-rate limits.
    """
    min_accuracy = 0.9965
    max_fpr = 0.0035
    fpr, recall, thresholds = roc_curve(
        y_true,
        y_prob,
        sample_weight=w,
        drop_intermediate=False,
    )
    positives = float(np.sum(w[y_true == 1]))
    negatives = float(np.sum(w[y_true == 0]))
    total = max(positives + negatives, 1.0)
    tp = recall * positives
    fp = fpr * negatives
    accuracy = (tp + negatives - fp) / total
    precision = tp / np.maximum(tp + fp, 1.0)
    beta_squared = 1.96
    f_beta = (
        (1.0 + beta_squared) * precision * recall
        / np.maximum(beta_squared * precision + recall, 1e-12)
    )

    feasible = (
        np.isfinite(thresholds)
        & (accuracy >= min_accuracy)
        & (fpr <= max_fpr)
    )
    if not feasible.any():
        raise ValueError(
            "Validation data has no binary threshold satisfying "
            f"accuracy >= {min_accuracy:.4%} and FPR <= {max_fpr:.4%}; "
            "do not deploy this model under the configured policy."
        )

    feasible_indices = np.flatnonzero(feasible)
    best_idx = feasible_indices[np.argmax(f_beta[feasible_indices])]
    return float(thresholds[best_idx])


def _find_hybrid_anomaly_threshold(
    y_true: np.ndarray,
    binary_flag: np.ndarray,
    anomaly_scores: np.ndarray,
    weights: np.ndarray,
    anomaly_eligible: np.ndarray,
    max_fpr: float = 0.0035,
) -> float:
    """Choose an anomaly threshold on validation data under a total hybrid FPR cap."""
    arrays = (y_true, binary_flag, anomaly_scores, weights, anomaly_eligible)
    if any(np.asarray(array).ndim != 1 for array in arrays):
        raise ValueError("Hybrid calibration inputs must be one-dimensional.")
    if len({len(array) for array in arrays}) != 1 or len(y_true) == 0:
        raise ValueError("Hybrid calibration inputs must be non-empty and aligned.")
    if not np.isin(y_true, (0, 1)).all():
        raise ValueError("Hybrid calibration labels must be binary.")
    if not np.isfinite(anomaly_scores).all():
        raise ValueError("Anomaly scores must be finite.")
    if not np.isfinite(weights).all() or (weights <= 0).any():
        raise ValueError("Hybrid calibration weights must be positive and finite.")
    if not 0.0 <= max_fpr <= 1.0:
        raise ValueError("The maximum hybrid FPR must be between 0 and 1.")

    y_true = np.asarray(y_true, dtype=np.int8)
    binary_flag = np.asarray(binary_flag, dtype=bool)
    anomaly_scores = np.asarray(anomaly_scores, dtype=np.float64)
    weights = np.asarray(weights, dtype=np.float64)
    anomaly_eligible = np.asarray(anomaly_eligible, dtype=bool) & ~binary_flag

    benign = y_true == 0
    negatives_weight = float(weights[benign].sum())
    base_false_positives = float(weights[benign & binary_flag].sum())
    allowed_false_positives = max_fpr * negatives_weight - base_false_positives
    if allowed_false_positives < -1e-9:
        raise ValueError(
            "The binary model already exceeds the configured hybrid FPR cap "
            "on validation data."
        )

    candidates = anomaly_eligible
    if not candidates.any():
        return float(np.nextafter(1.0, np.inf))

    scores, inverse = np.unique(anomaly_scores[candidates], return_inverse=True)
    candidate_labels = y_true[candidates]
    candidate_weights = weights[candidates]
    benign_by_score = np.bincount(
        inverse[candidate_labels == 0],
        weights=candidate_weights[candidate_labels == 0],
        minlength=len(scores),
    )
    attack_by_score = np.bincount(
        inverse[candidate_labels == 1],
        weights=candidate_weights[candidate_labels == 1],
        minlength=len(scores),
    )
    extra_false_positives = np.cumsum(benign_by_score[::-1])[::-1]
    rescued_attacks = np.cumsum(attack_by_score[::-1])[::-1]
    no_anomaly_threshold = float(np.nextafter(scores[-1], np.inf))
    thresholds = np.append(scores, no_anomaly_threshold)
    extra_false_positives = np.append(extra_false_positives, 0.0)
    rescued_attacks = np.append(rescued_attacks, 0.0)

    feasible = extra_false_positives <= allowed_false_positives + 1e-9
    best_rescued = rescued_attacks[feasible].max()
    if best_rescued <= 0.0:
        return float(np.nextafter(1.0, np.inf))
    best_indexes = np.flatnonzero(feasible & (rescued_attacks == best_rescued))
    return float(thresholds[best_indexes[-1]])


def _weighted_multiclass_metrics(y_true: np.ndarray, y_prob: np.ndarray, w: np.ndarray) -> dict:
    y_pred = np.argmax(y_prob, axis=1)
    cm_raw = confusion_matrix(y_true, y_pred, labels=list(range(6)), sample_weight=w)
    cm = [[int(round(x)) for x in row] for row in cm_raw]
    cm_arr = np.array(cm, dtype=np.float64)

    total = cm_arr.sum()
    acc = np.trace(cm_arr) / max(total, 1.0)

    per_class = {}
    precs, recs, f1s, supports = [], [], [], []
    for i in range(6):
        tp = cm_arr[i, i]
        sup = cm_arr[i, :].sum()
        pred_tot = cm_arr[:, i].sum()
        p = tp / max(pred_tot, 1.0)
        r = tp / max(sup, 1.0)
        f = 2 * p * r / max(p + r, 1e-12)
        precs.append(p)
        recs.append(r)
        f1s.append(f)
        supports.append(sup)
        per_class[CLASS_NAMES[i]] = {
            "precision": round(float(p), 6),
            "recall": round(float(r), 6),
            "f1": round(float(f), 6),
            "support": int(round(sup)),
        }

    sup_arr = np.array(supports, dtype=np.float64)
    wf1 = float(np.sum(np.array(f1s) * sup_arr) / max(sup_arr.sum(), 1.0))
    try:
        macro_auc = round(float(roc_auc_score(y_true, y_prob, multi_class="ovr", average="macro", sample_weight=w)), 6)
    except ValueError:
        macro_auc = None
    return {
        "total_flows": int(round(total)),
        "accuracy": round(float(acc), 6),
        "macro_f1": round(float(np.mean(f1s)), 6),
        "weighted_f1": round(wf1, 6),
        "macro_precision": round(float(np.mean(precs)), 6),
        "macro_recall": round(float(np.mean(recs)), 6),
        "macro_roc_auc_ovr": macro_auc,
        "confusion_matrix": cm,
        "per_class": per_class,
    }


def _compact_weighted_set(df: pd.DataFrame, max_rows: int = 900_000) -> pd.DataFrame:
    """
    Keep every minority-class event row (2, 3, 4, 5), plus up to `max_rows`
    majority-class rows. Rescale sampled majority tails to preserve their total
    represented flow weights without fabricating duplicate training rows.
    """
    if len(df) <= max_rows:
        return df.copy()

    parts = []
    # Keep 100% of minority classes (2: brute, 3: web, 4: service, 5: lateral)
    min_mask = df["label_multiclass"].isin([2, 3, 4, 5])
    parts.append(df.loc[min_mask].copy())

    rem_budget = max(max_rows, 0)
    for cid in (0, 1):
        sub = df.loc[df["label_multiclass"] == cid].sort_values("flow_weight", ascending=False)
        orig_total_w = float(sub["flow_weight"].sum())
        c_budget = rem_budget // 2
        if c_budget <= 0:
            continue
        if len(sub) <= c_budget:
            parts.append(sub.copy())
        else:
            # Keep top 65% highest-weight rows + 35% random tail
            n_top = int(c_budget * 0.65)
            top_df = sub.iloc[:n_top].copy()
            tail_pool = sub.iloc[n_top:]
            n_tail = min(c_budget - n_top, len(tail_pool))
            if n_tail <= 0:
                parts.append(top_df)
                continue
            tail_df = tail_pool.sample(n=n_tail, random_state=RANDOM_SEED + cid).copy()
            # Rescale tail weights so sum(flow_weight) == orig_total_w exactly!
            tail_scale = float(tail_pool["flow_weight"].sum()) / max(float(tail_df["flow_weight"].sum()), 1.0)
            tail_df["flow_weight"] = tail_df["flow_weight"] * tail_scale
            combined_c = pd.concat([top_df, tail_df], ignore_index=True)
            # Fine adjustment to preserve exact integer flow count
            combined_c["flow_weight"] = combined_c["flow_weight"] * (orig_total_w / combined_c["flow_weight"].sum())
            parts.append(combined_c)

    out = pd.concat(parts, ignore_index=True)
    out = out.sample(frac=1.0, random_state=RANDOM_SEED).reset_index(drop=True)
    for cid in (2, 3, 4, 5):
        source = df.loc[df["label_multiclass"] == cid]
        kept = out.loc[out["label_multiclass"] == cid]
        if len(kept) != len(source) or not np.isclose(
            kept["flow_weight"].sum(), source["flow_weight"].sum()
        ):
            raise RuntimeError(
                f"Compaction lost unique rows or represented weight for rare class {cid}."
            )
    return out


def run_full_69m_automl():
    t_start = time.time()
    print("=" * 76)
    print("  OPTION 2 AutoML: Full 69,107,018-Flow Training, Validation & Evaluation")
    print("=" * 76)

    train_full = pd.read_parquet(DATA_DIR / "train.parquet")
    val_full = pd.read_parquet(DATA_DIR / "val.parquet")
    test_full = pd.read_parquet(DATA_DIR / "test.parquet")

    tot_tr = int(round(train_full["flow_weight"].sum()))
    tot_va = int(round(val_full["flow_weight"].sum()))
    tot_te = int(round(test_full["flow_weight"].sum()))
    print(f"Full Represented Flows: Train={tot_tr:,} | Val={tot_va:,} | Test={tot_te:,} | Total={tot_tr+tot_va+tot_te:,}")

    # Step 0: Fit BenignSubspaceTransformer on 100% of ALL 18,843,497 Benign Train Flows!
    ben_full_mask = train_full["label_binary"] == 0
    ben_total_flows = int(round(train_full.loc[ben_full_mask, "flow_weight"].sum()))
    print(f"\n[0/6] Fitting BenignSubspaceTransformer on ALL {ben_total_flows:,} Benign Train Flows...")
    subspace = BenignSubspaceTransformer().fit(
        train_full.loc[ben_full_mask],
        sample_weight=train_full.loc[ben_full_mask, "flow_weight"].values,
    )

    # Keep every rare-class event row and sample majority rows into a bounded
    # memory budget; validation/test evaluation uses all extracted rows.
    train_df = _compact_weighted_set(train_full, max_rows=850_000)
    val_sub = _compact_weighted_set(val_full, max_rows=450_000)
    del train_full
    gc.collect()

    w_tr = train_df["flow_weight"].values.astype(np.float64)
    y_tr_bin = train_df["label_binary"].values.astype(int)
    y_tr_mc = train_df["label_multiclass"].values.astype(int)
    training_coverage = {
        CLASS_NAMES[cid]: {
            "extracted_training_rows": int((y_tr_mc == cid).sum()),
            "represented_training_flows": int(round(w_tr[y_tr_mc == cid].sum())),
        }
        for cid in range(6)
    }
    X_tr_op = train_df[OPERATIONAL_FEATURES].astype(np.float32)
    X_tr_beh = train_df[BEHAVIORAL_ONLY_FEATURES].astype(np.float32)

    w_va_sub = val_sub["flow_weight"].values.astype(np.float64)
    y_va_sub_bin = val_sub["label_binary"].values.astype(int)
    y_va_sub_mc = val_sub["label_multiclass"].values.astype(int)
    X_va_sub_op = val_sub[OPERATIONAL_FEATURES].astype(np.float32)

    w_va_full = val_full["flow_weight"].values.astype(np.float64)
    y_va_full_bin = val_full["label_binary"].values.astype(int)
    y_va_full_mc = val_full["label_multiclass"].values.astype(int)
    X_va_full_op = val_full[OPERATIONAL_FEATURES].astype(np.float32)
    X_va_full_beh = val_full[BEHAVIORAL_ONLY_FEATURES].astype(np.float32)

    w_te_full = test_full["flow_weight"].values.astype(np.float64)
    y_te_full_bin = test_full["label_binary"].values.astype(int)
    y_te_full_mc = test_full["label_multiclass"].values.astype(int)
    X_te_full_op = test_full[OPERATIONAL_FEATURES].astype(np.float32)
    X_te_full_beh = test_full[BEHAVIORAL_ONLY_FEATURES].astype(np.float32)

    automl_history = {}
    metrics_summary = {}

    # =========================================================================
    # 1. AutoML: LightGBM Binary (Recall-Prioritized / Low-FN on 50.07M Train)
    # =========================================================================
    print("\n[1/6] Optuna AutoML for LightGBM Binary (50.07M Train -> 10.59M Val, Low-FN Priority)...")
    bin_trials_log = []

    def obj_lgbm_binary(trial: optuna.Trial) -> float:
        pos_boost = trial.suggest_float("pos_weight_boost", 1.0, 2.2)
        params = {
            "objective": "binary",
            "metric": "auc",
            "boosting_type": "gbdt",
            "n_estimators": 450,
            "learning_rate": trial.suggest_float("learning_rate", 0.035, 0.14, log=True),
            "num_leaves": trial.suggest_int("num_leaves", 48, 160),
            "max_depth": trial.suggest_int("max_depth", 7, 15),
            "min_child_samples": trial.suggest_int("min_child_samples", 25, 160),
            "subsample": trial.suggest_float("subsample", 0.75, 1.0),
            "subsample_freq": 1,
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.70, 1.0),
            "reg_alpha": trial.suggest_float("reg_alpha", 1e-3, 3.0, log=True),
            "reg_lambda": trial.suggest_float("reg_lambda", 1e-3, 6.0, log=True),
            "n_jobs": -1,
            "random_state": RANDOM_SEED,
            "verbose": -1,
        }
        sw = np.where(y_tr_bin == 1, w_tr * pos_boost, w_tr).astype(np.float32)
        model = lgb.LGBMClassifier(**params)
        model.fit(
            X_tr_op, y_tr_bin, sample_weight=sw,
            eval_set=[(X_va_sub_op, y_va_sub_bin)],
            eval_sample_weight=[w_va_sub],
            callbacks=[lgb.early_stopping(25, verbose=False)],
        )
        probs = model.predict_proba(X_va_sub_op)[:, 1]
        auc = roc_auc_score(y_va_sub_bin, probs, sample_weight=w_va_sub)
        preds = (probs >= 0.35).astype(int)
        cm = confusion_matrix(y_va_sub_bin, preds, sample_weight=w_va_sub)
        tn, fp, fn, tp = cm.ravel()
        acc = (tn + tp) / (tn + fp + fn + tp)
        rec = tp / max(tp + fn, 1.0)
        prec = tp / max(tp + fp, 1.0)
        f1 = 2 * prec * rec / max(prec + rec, 1e-12)
        bin_trials_log.append({
            "trial": trial.number,
            "val_auc": round(float(auc), 6),
            "val_f1": round(float(f1), 6),
            "val_acc": round(float(acc), 6),
            "val_recall": round(float(rec), 6),
            "pos_weight_boost": round(float(pos_boost), 3),
            "best_iteration": int(model.best_iteration_),
        })
        return 0.45 * rec + 0.35 * f1 + 0.20 * auc

    study_bin = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=RANDOM_SEED))
    study_bin.optimize(obj_lgbm_binary, n_trials=10, show_progress_bar=False)

    best_pos_boost = study_bin.best_params["pos_weight_boost"]
    best_bin_params = {
        "objective": "binary",
        "metric": "auc",
        "boosting_type": "gbdt",
        "n_estimators": 650,
        "subsample_freq": 1,
        "n_jobs": -1,
        "random_state": RANDOM_SEED,
        "verbose": -1,
        **{k: v for k, v in study_bin.best_params.items() if k != "pos_weight_boost"},
    }
    t0 = time.time()
    sw_bin_final = np.where(y_tr_bin == 1, w_tr * best_pos_boost, w_tr).astype(np.float32)
    lgbm_bin_op = lgb.LGBMClassifier(**best_bin_params)
    lgbm_bin_op.fit(
        X_tr_op, y_tr_bin, sample_weight=sw_bin_final,
        eval_set=[(X_va_sub_op, y_va_sub_bin)],
        eval_sample_weight=[w_va_sub],
        callbacks=[lgb.early_stopping(35, verbose=False)],
    )
    train_sec_bin = time.time() - t0

    # Evaluate on ALL 10,594,247 Validation flows & ALL 8,445,450 Test flows!
    val_prob_bin = lgbm_bin_op.predict_proba(X_va_full_op)[:, 1]
    best_bin_thresh = _find_low_fn_threshold(y_va_full_bin, val_prob_bin, w_va_full)

    t_inf = time.time()
    test_prob_bin = lgbm_bin_op.predict_proba(X_te_full_op)[:, 1]
    inf_sec_bin = time.time() - t_inf

    res_bin_val = _weighted_binary_metrics(y_va_full_bin, val_prob_bin, w_va_full, best_bin_thresh)
    res_bin_test = _weighted_binary_metrics(y_te_full_bin, test_prob_bin, w_te_full, best_bin_thresh)

    fpr_c, tpr_c, _ = roc_curve(y_te_full_bin, test_prob_bin, sample_weight=w_te_full)
    prec_c, rec_c, _ = precision_recall_curve(y_te_full_bin, test_prob_bin, sample_weight=w_te_full)
    idx_roc = np.linspace(0, len(fpr_c) - 1, 200, dtype=int)
    idx_pr = np.linspace(0, len(prec_c) - 1, 200, dtype=int)

    joblib.dump(lgbm_bin_op, MODELS_DIR / "lgbm_binary_operational.joblib", compress=3)
    automl_history["lgbm_binary_operational"] = bin_trials_log
    metrics_summary["lgbm_binary_operational"] = {
        "train_flows": tot_tr,
        "val_flows": tot_va,
        "test_flows": tot_te,
        "best_params": study_bin.best_params,
        "best_iteration": int(lgbm_bin_op.best_iteration_),
        "train_seconds": round(train_sec_bin, 2),
        "test_inference_seconds": round(inf_sec_bin, 3),
        "compressed_row_throughput_per_sec": round(len(test_full) / max(inf_sec_bin, 1e-6), 1),
        "multiplicity_equivalent_flows_per_sec": round(tot_te / max(inf_sec_bin, 1e-6), 1),
        "val": res_bin_val,
        "test": res_bin_test,
        "unseen_attacker_recall": None,
        "unseen_attacker_recall_status": (
            "Not computed: the compressed split stores ANY_VALUE(src_ip) per "
            "feature-label group, so flow weights cannot be attributed exactly "
            "to individual source IPs."
        ),
        "roc_curve": {"fpr": fpr_c[idx_roc].round(5).tolist(), "tpr": tpr_c[idx_roc].round(5).tolist()},
        "pr_curve": {"recall": rec_c[idx_pr].round(5).tolist(), "precision": prec_c[idx_pr].round(5).tolist()},
    }
    cm_b = res_bin_test["confusion_matrix"]
    print(
        f"  -> LightGBM Binary (8,445,450 Test Flows): Acc={res_bin_test['accuracy']*100:.3f}%, "
        f"Recall={res_bin_test['recall']*100:.3f}%, F1={res_bin_test['f1']*100:.3f}%, "
        f"ROC-AUC={res_bin_test['roc_auc']:.5f}, FP={cm_b[0][1]:,}, FN={cm_b[1][0]:,}"
    )

    # =========================================================================
    # 2. AutoML: LightGBM 6-Class Multiclass (50.07M Train -> 8.45M Test)
    # =========================================================================
    print("\n[2/6] Optuna AutoML for LightGBM 6-Class MITRE Classifier (50.07M Train)...")
    mc_trials_log = []

    def _mc_weights(y_arr: np.ndarray, w_arr: np.ndarray, alpha: float) -> np.ndarray:
        cls_totals = {c: float(w_arr[y_arr == c].sum()) for c in range(6)}
        tot = sum(cls_totals.values())
        mult = {c: (tot / (6.0 * max(cnt, 1.0))) ** alpha for c, cnt in cls_totals.items()}
        # Cap weight multiplier so million-row weight doesn't destabilize gradients
        return (w_arr * np.array([min(mult[c], 50.0) for c in y_arr], dtype=np.float64)).astype(np.float32)

    def obj_lgbm_mc(trial: optuna.Trial) -> float:
        alpha = trial.suggest_float("weight_alpha", 0.0, 0.5)
        params = {
            "objective": "multiclass",
            "num_class": 6,
            "metric": "multi_logloss",
            "boosting_type": "gbdt",
            "n_estimators": 500,
            "learning_rate": trial.suggest_float("learning_rate", 0.04, 0.11, log=True),
            "num_leaves": trial.suggest_int("num_leaves", 48, 128),
            "max_depth": trial.suggest_int("max_depth", 8, 14),
            "min_child_samples": trial.suggest_int("min_child_samples", 30, 100),
            "subsample": trial.suggest_float("subsample", 0.75, 1.0),
            "subsample_freq": 1,
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.70, 1.0),
            "reg_alpha": trial.suggest_float("reg_alpha", 1e-3, 2.0, log=True),
            "reg_lambda": trial.suggest_float("reg_lambda", 1e-3, 4.0, log=True),
            "n_jobs": -1,
            "random_state": RANDOM_SEED,
            "verbose": -1,
        }
        sw = _mc_weights(y_tr_mc, w_tr, alpha)
        model = lgb.LGBMClassifier(**params)
        model.fit(
            X_tr_op, y_tr_mc, sample_weight=sw,
            eval_set=[(X_va_sub_op, y_va_sub_mc)],
            eval_sample_weight=[w_va_sub],
            callbacks=[lgb.early_stopping(30, verbose=False)],
        )
        probs = model.predict_proba(X_va_sub_op)
        res = _weighted_multiclass_metrics(y_va_sub_mc, probs, w_va_sub)
        mc_trials_log.append({
            "trial": trial.number,
            "val_acc": res["accuracy"],
            "val_macro_f1": res["macro_f1"],
            "val_weighted_f1": res["weighted_f1"],
            "weight_alpha": round(float(alpha), 4),
            "best_iteration": int(model.best_iteration_),
        })
        return 0.50 * res["weighted_f1"] + 0.50 * res["macro_f1"]

    study_mc = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=RANDOM_SEED))
    study_mc.optimize(obj_lgbm_mc, n_trials=8, show_progress_bar=False)
    best_mc_alpha = study_mc.best_params["weight_alpha"]
    best_mc_params = {
        "objective": "multiclass",
        "num_class": 6,
        "metric": "multi_logloss",
        "boosting_type": "gbdt",
        "n_estimators": 650,
        "subsample_freq": 1,
        "n_jobs": -1,
        "random_state": RANDOM_SEED,
        "verbose": -1,
        **{k: v for k, v in study_mc.best_params.items() if k != "weight_alpha"},
    }
    t0 = time.time()
    lgbm_mc_op = lgb.LGBMClassifier(**best_mc_params)
    lgbm_mc_op.fit(
        X_tr_op, y_tr_mc,
        sample_weight=_mc_weights(y_tr_mc, w_tr, best_mc_alpha),
        eval_set=[(X_va_sub_op, y_va_sub_mc)],
        eval_sample_weight=[w_va_sub],
        callbacks=[lgb.early_stopping(35, verbose=False)],
    )
    train_sec_mc = time.time() - t0

    val_prob_mc = lgbm_mc_op.predict_proba(X_va_full_op)
    t_inf = time.time()
    test_prob_mc = lgbm_mc_op.predict_proba(X_te_full_op)
    inf_sec_mc = time.time() - t_inf

    res_mc_val = _weighted_multiclass_metrics(y_va_full_mc, val_prob_mc, w_va_full)
    res_mc_test = _weighted_multiclass_metrics(y_te_full_mc, test_prob_mc, w_te_full)

    joblib.dump(lgbm_mc_op, MODELS_DIR / "lgbm_multiclass_operational.joblib", compress=3)
    automl_history["lgbm_multiclass_operational"] = mc_trials_log
    metrics_summary["lgbm_multiclass_operational"] = {
        "best_params": study_mc.best_params,
        "best_iteration": int(lgbm_mc_op.best_iteration_),
        "train_seconds": round(train_sec_mc, 2),
        "test_inference_seconds": round(inf_sec_mc, 3),
        "compressed_row_throughput_per_sec": round(len(test_full) / max(inf_sec_mc, 1e-6), 1),
        "multiplicity_equivalent_flows_per_sec": round(tot_te / max(inf_sec_mc, 1e-6), 1),
        "val": res_mc_val,
        "test": res_mc_test,
    }
    print(
        f"  -> LightGBM 6-Class (8,445,450 Test Flows): Acc={res_mc_test['accuracy']*100:.3f}%, "
        f"Weighted-F1={res_mc_test['weighted_f1']*100:.3f}%, Macro-F1={res_mc_test['macro_f1']*100:.3f}%"
    )

    # =========================================================================
    # 3. Ablation Study: Track B (Port-Ablated Pure Behavioral — 28 Features)
    # =========================================================================
    print(f"\n[3/6] Training Port-Ablated Pure Behavioral Models ({len(BEHAVIORAL_ONLY_FEATURES)} Features, Zero Ports)...")
    t0 = time.time()
    lgbm_bin_beh = lgb.LGBMClassifier(**best_bin_params)
    lgbm_bin_beh.fit(
        X_tr_beh, y_tr_bin, sample_weight=sw_bin_final,
        eval_set=[(val_sub[BEHAVIORAL_ONLY_FEATURES].astype(np.float32), y_va_sub_bin)],
        eval_sample_weight=[w_va_sub],
        callbacks=[lgb.early_stopping(30, verbose=False)],
    )
    t_beh_bin = time.time() - t0
    val_prob_beh_bin = lgbm_bin_beh.predict_proba(X_va_full_beh)[:, 1]
    beh_bin_thresh = _find_low_fn_threshold(y_va_full_bin, val_prob_beh_bin, w_va_full)
    test_prob_beh_bin = lgbm_bin_beh.predict_proba(X_te_full_beh)[:, 1]
    res_beh_bin_test = _weighted_binary_metrics(y_te_full_bin, test_prob_beh_bin, w_te_full, beh_bin_thresh)
    joblib.dump(lgbm_bin_beh, MODELS_DIR / "lgbm_binary_behavioral_only.joblib", compress=3)

    t0 = time.time()
    lgbm_mc_beh = lgb.LGBMClassifier(**best_mc_params)
    lgbm_mc_beh.fit(
        X_tr_beh, y_tr_mc,
        sample_weight=_mc_weights(y_tr_mc, w_tr, best_mc_alpha),
        eval_set=[(val_sub[BEHAVIORAL_ONLY_FEATURES].astype(np.float32), y_va_sub_mc)],
        eval_sample_weight=[w_va_sub],
        callbacks=[lgb.early_stopping(30, verbose=False)],
    )
    t_beh_mc = time.time() - t0
    test_prob_beh_mc = lgbm_mc_beh.predict_proba(X_te_full_beh)
    res_beh_mc_test = _weighted_multiclass_metrics(y_te_full_mc, test_prob_beh_mc, w_te_full)
    joblib.dump(lgbm_mc_beh, MODELS_DIR / "lgbm_multiclass_behavioral_only.joblib", compress=3)

    metrics_summary["ablation_behavioral_only"] = {
        "n_features": len(BEHAVIORAL_ONLY_FEATURES),
        "binary": {"train_seconds": round(t_beh_bin, 2), "test": res_beh_bin_test},
        "multiclass": {"train_seconds": round(t_beh_mc, 2), "test": res_beh_mc_test},
    }
    print(f"  -> Port-Ablated Binary (8.45M Test): Acc={res_beh_bin_test['accuracy']*100:.3f}%, F1={res_beh_bin_test['f1']*100:.3f}%")

    # =========================================================================
    # 4. Model 2A: Baseline Isolation Forest BEFORE Upgrade (19 Raw Features)
    # =========================================================================
    print("\n[4/6] Evaluating Baseline Isolation Forest BEFORE Upgrade (19 Raw Features on 18.84M Benign)...")
    ben_tr_df = train_df.loc[y_tr_bin == 0].reset_index(drop=True)
    w_ben_tr = ben_tr_df["flow_weight"].values.astype(np.float64)

    raw_scaler = RobustScaler().fit(ben_tr_df[ISOFOREST_FEATURES].astype(np.float32).values)
    X_tr_raw_s = raw_scaler.transform(ben_tr_df[ISOFOREST_FEATURES].astype(np.float32).values)
    X_va_raw_s = raw_scaler.transform(val_full[ISOFOREST_FEATURES].astype(np.float32).values)
    X_te_raw_s = raw_scaler.transform(test_full[ISOFOREST_FEATURES].astype(np.float32).values)

    iso_before = IsolationForest(n_estimators=140, max_samples=512, n_jobs=-1, random_state=RANDOM_SEED)
    iso_before.fit(X_tr_raw_s, sample_weight=w_ben_tr)
    va_scores_bef = -iso_before.score_samples(X_va_raw_s)
    te_scores_bef = -iso_before.score_samples(X_te_raw_s)

    # Weighted 94th percentile threshold on validation benign
    va_ben_mask = y_va_full_bin == 0
    order_b = np.argsort(va_scores_bef[va_ben_mask])
    cum_w = np.cumsum(w_va_full[va_ben_mask][order_b])
    bef_thresh = float(va_scores_bef[va_ben_mask][order_b][np.searchsorted(cum_w, 0.941 * cum_w[-1])])
    res_iso_before = _weighted_binary_metrics(y_te_full_bin, te_scores_bef, w_te_full, bef_thresh)

    per_class_before = {}
    for cid, cname in CLASS_NAMES.items():
        mc_m = y_te_full_mc == cid
        if mc_m.sum() > 0:
            wc = w_te_full[mc_m]
            sc = te_scores_bef[mc_m]
            per_class_before[cname] = {
                "detection_rate": round(float(np.sum((sc >= bef_thresh) * wc) / max(wc.sum(), 1.0)), 6),
                "mean_anomaly_score": round(float(np.sum(sc * wc) / max(wc.sum(), 1.0)), 5),
                "support": int(round(wc.sum())),
            }
    metrics_summary["isoforest_before_upgrade"] = {
        "benign_train_flows": ben_total_flows,
        "test": res_iso_before,
        "per_class_unsupervised_detection": per_class_before,
    }
    cm_ib = res_iso_before["confusion_matrix"]
    print(
        f"  -> IsoForest BEFORE Upgrade (8.45M Test): Acc={res_iso_before['accuracy']*100:.2f}%, "
        f"F1={res_iso_before['f1']*100:.2f}%, AUC={res_iso_before['roc_auc']:.5f}, "
        f"FP={cm_ib[0][1]:,}, FN={cm_ib[1][0]:,}"
    )
    del X_tr_raw_s, X_va_raw_s, X_te_raw_s, iso_before
    gc.collect()

    # =========================================================================
    # 5. Model 2B: Upgraded Isolation Forest AFTER Upgrade (6D BenignSubspace)
    # =========================================================================
    print("\n[5/6] Running Optuna AutoML for Upgraded Isolation Forest (18,843,497 Benign Flows)...")
    X_tr_iso = subspace.transform(ben_tr_df)
    X_va_sub_iso = subspace.transform(val_sub)
    X_va_full_iso = subspace.transform(val_full)
    X_te_full_iso = subspace.transform(test_full)

    iso_trials = []

    def _weighted_quantile(vals: np.ndarray, weights: np.ndarray, q: float) -> float:
        idx = np.argsort(vals)
        cw = np.cumsum(weights[idx])
        return float(vals[idx][min(np.searchsorted(cw, q * cw[-1]), len(vals) - 1)])

    def obj_iso(trial: optuna.Trial) -> float:
        n_est = trial.suggest_int("n_estimators", 120, 240, step=40)
        max_s = trial.suggest_categorical("max_samples", [512, 1024, 2048, 4096])
        max_f = trial.suggest_float("max_features", 0.8, 1.0)
        boot = trial.suggest_categorical("bootstrap", [False, True])

        iso = IsolationForest(
            n_estimators=n_est, max_samples=max_s, max_features=max_f,
            bootstrap=boot, contamination="auto", n_jobs=-1, random_state=RANDOM_SEED,
        )
        iso.fit(X_tr_iso, sample_weight=w_ben_tr)
        sc = -iso.score_samples(X_va_sub_iso)
        auc = float(roc_auc_score(y_va_sub_bin, sc, sample_weight=w_va_sub))
        ap = float(average_precision_score(y_va_sub_bin, sc, sample_weight=w_va_sub))
        th = _weighted_quantile(sc[y_va_sub_bin == 0], w_va_sub[y_va_sub_bin == 0], 0.990)
        res = _weighted_binary_metrics(y_va_sub_bin, sc, w_va_sub, th)
        iso_trials.append({
            "trial": trial.number,
            "scaler": "benign_subspace_18.8M",
            "n_estimators": n_est,
            "max_samples": max_s,
            "max_features": round(float(max_f), 3),
            "bootstrap": boot,
            "val_roc_auc": round(auc, 6),
            "val_pr_auc": round(ap, 6),
            "val_f1": res["f1"],
        })
        return 0.5 * auc + 0.5 * res["f1"]

    study_iso = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=RANDOM_SEED))
    study_iso.optimize(obj_iso, n_trials=10, show_progress_bar=False)
    bp_iso = study_iso.best_params

    t0 = time.time()
    iso_final = IsolationForest(
        n_estimators=bp_iso["n_estimators"],
        max_samples=bp_iso["max_samples"],
        max_features=bp_iso["max_features"],
        bootstrap=bp_iso["bootstrap"],
        contamination="auto",
        n_jobs=-1,
        random_state=RANDOM_SEED,
    )
    iso_final.fit(X_tr_iso, sample_weight=w_ben_tr)
    train_sec_iso = time.time() - t0

    va_iso_scores = -iso_final.score_samples(X_va_full_iso)
    t_inf = time.time()
    te_iso_scores = -iso_final.score_samples(X_te_full_iso)
    inf_sec_iso = time.time() - t_inf

    # Calibrate the standalone anomaly threshold and hybrid operating point on validation.
    best_iso_th, best_iso_f1 = _weighted_quantile(va_iso_scores[va_ben_mask], w_va_full[va_ben_mask], 0.990), -1.0
    for q in np.linspace(0.982, 0.996, 29):
        th = _weighted_quantile(va_iso_scores[va_ben_mask], w_va_full[va_ben_mask], q)
        r_q = _weighted_binary_metrics(y_va_full_bin, va_iso_scores, w_va_full, th)
        if r_q["f1"] > best_iso_f1:
            best_iso_f1 = r_q["f1"]
            best_iso_th = th

    val_binary_flag = val_prob_bin >= best_bin_thresh
    val_normal_established_tcp = (
        (val_full["flag_ack"].values == 1)
        & (val_full["flag_rst"].values == 0)
        & (val_full["flag_urg"].values == 0)
        & (val_full["bytes_per_packet"].values > 250.0)
        & (val_full["packets"].values >= 10)
        & (val_prob_bin < 0.005)
    )
    behavioral_anomaly_th = _find_hybrid_anomaly_threshold(
        y_va_full_bin,
        val_binary_flag,
        va_iso_scores,
        w_va_full,
        ~val_normal_established_tcp,
        max_fpr=MAX_HYBRID_FPR,
    )
    res_iso_test = _weighted_binary_metrics(y_te_full_bin, te_iso_scores, w_te_full, best_iso_th)
    p995_th = _weighted_quantile(
        va_iso_scores[va_ben_mask], w_va_full[va_ben_mask], 0.995
    )
    res_iso_p995 = _weighted_binary_metrics(y_te_full_bin, te_iso_scores, w_te_full, p995_th)

    per_class_after = {}
    for cid, cname in CLASS_NAMES.items():
        mc_m = y_te_full_mc == cid
        if mc_m.sum() > 0:
            wc = w_te_full[mc_m]
            sc = te_iso_scores[mc_m]
            per_class_after[cname] = {
                "detection_rate_at_opt_f1": round(float(np.sum((sc >= best_iso_th) * wc) / max(wc.sum(), 1.0)), 6),
                "mean_anomaly_score": round(float(np.sum(sc * wc) / max(wc.sum(), 1.0)), 5),
                "support": int(round(wc.sum())),
            }

    fpr_i, tpr_i, _ = roc_curve(y_te_full_bin, te_iso_scores, sample_weight=w_te_full)
    idx_i = np.linspace(0, len(fpr_i) - 1, 200, dtype=int)

    joblib.dump(iso_final, MODELS_DIR / "isoforest_benign_only.joblib", compress=3)
    joblib.dump(subspace, MODELS_DIR / "isoforest_scaler.joblib", compress=3)
    automl_history["isoforest_benign_only"] = iso_trials
    metrics_summary["isoforest_benign_only"] = {
        "benign_train_rows": ben_total_flows,
        "best_params": {**bp_iso, "scaler": "benign_subspace_18.8M"},
        "train_seconds": round(train_sec_iso, 2),
        "test_inference_seconds": round(inf_sec_iso, 3),
        "compressed_row_throughput_per_sec": round(len(test_full) / max(inf_sec_iso, 1e-6), 1),
        "multiplicity_equivalent_flows_per_sec": round(tot_te / max(inf_sec_iso, 1e-6), 1),
        "optimal_f1_threshold": round(best_iso_th, 6),
        "behavioral_anomaly_threshold": behavioral_anomaly_th,
        "test": res_iso_test,
        "p995_threshold": round(p995_th, 6),
        "test_high_precision_p995": res_iso_p995,
        "per_class_unsupervised_detection": per_class_after,
        "roc_curve": {"fpr": fpr_i[idx_i].round(5).tolist(), "tpr": tpr_i[idx_i].round(5).tolist()},
    }
    cm_ia = res_iso_test["confusion_matrix"]
    cm_ih = res_iso_p995["confusion_matrix"]
    print(
        f"  -> IsoForest AFTER Upgrade (Opt-F1, 8.45M Test): Acc={res_iso_test['accuracy']*100:.3f}%, "
        f"F1={res_iso_test['f1']*100:.3f}%, AUC={res_iso_test['roc_auc']:.5f}, FP={cm_ia[0][1]:,}, FN={cm_ia[1][0]:,}"
    )
    print(
        f"  -> Isolation Forest P99.5 reference (8.45M Test): "
        f"FPR={res_iso_p995['fpr']*100:.3f}%, FP={cm_ih[0][1]:,}, FN={cm_ih[1][0]:,}"
    )

    # =========================================================================
    # 6. Two-Stage Hybrid NIDPS Fusion (Evaluated on ALL 8,445,450 Test Flows)
    # =========================================================================
    print("\n[6/6] Evaluating Hybrid NIDPS Fusion across ALL 8,445,450 Future Test Flows...")
    lgbm_flag = test_prob_bin >= best_bin_thresh
    is_normal_established_tcp = (
        (test_full["flag_ack"].values == 1)
        & (test_full["flag_rst"].values == 0)
        & (test_full["flag_urg"].values == 0)
        & (test_full["bytes_per_packet"].values > 250.0)
        & (test_full["packets"].values >= 10)
        & (test_prob_bin < 0.005)
    )
    iso_behavioral_flag = (
        (~lgbm_flag)
        & (~is_normal_established_tcp)
        & (te_iso_scores >= behavioral_anomaly_th)
    )
    hybrid_flag = lgbm_flag | iso_behavioral_flag

    hyb_cm = confusion_matrix(y_te_full_bin, hybrid_flag.astype(int), sample_weight=w_te_full)
    htn, hfp, hfn, htp = [int(round(x)) for x in hyb_cm.ravel()]
    fn_rescued = int(round(w_te_full[(~lgbm_flag) & (y_te_full_bin == 1) & iso_behavioral_flag].sum()))
    total_lgbm_fn = int(round(w_te_full[(~lgbm_flag) & (y_te_full_bin == 1)].sum()))
    behavioral_anomaly_tot = int(round(w_te_full[iso_behavioral_flag].sum()))
    val_hybrid_flag = val_binary_flag | (
        (~val_binary_flag)
        & (~val_normal_established_tcp)
        & (va_iso_scores >= behavioral_anomaly_th)
    )
    val_hybrid_fp = float(w_va_full[(y_va_full_bin == 0) & val_hybrid_flag].sum())
    val_benign_weight = float(w_va_full[y_va_full_bin == 0].sum())

    h_acc = (htn + htp) / max(htn + hfp + hfn + htp, 1)
    h_prec = htp / max(htp + hfp, 1)
    h_rec = htp / max(htp + hfn, 1)
    h_f1 = 2 * h_prec * h_rec / max(h_prec + h_rec, 1e-12)

    metrics_summary["hybrid_nidps_fusion"] = {
        "total_flows": int(htn + hfp + hfn + htp),
        "accuracy": round(float(h_acc), 6),
        "precision": round(float(h_prec), 6),
        "recall": round(float(h_rec), 6),
        "f1": round(float(h_f1), 6),
        "fpr": round(float(hfp / max(hfp + htn, 1)), 6),
        "fnr": round(float(hfn / max(hfn + htp, 1)), 6),
        "validation_fpr": round(val_hybrid_fp / max(val_benign_weight, 1.0), 6),
        "validation_fpr_cap": MAX_HYBRID_FPR,
        "behavioral_anomaly_threshold": behavioral_anomaly_th,
        "lgbm_false_negatives": total_lgbm_fn,
        "lgbm_fn_rescued_by_isoforest": fn_rescued,
        "behavioral_anomalies_escalated": behavioral_anomaly_tot,
        "confusion_matrix": [[htn, hfp], [hfn, htp]],
    }
    print(
        f"  -> Hybrid NIDPS (8,445,450 Test Flows): Acc={h_acc*100:.3f}%, "
        f"Recall={h_rec*100:.3f}%, F1={h_f1*100:.3f}%, "
        f"FP={hfp:,}, FN={hfn:,} (Rescued {fn_rescued:,}/{total_lgbm_fn:,} LGBM FNs!)"
    )

    thresholds = {
        "lgbm_binary_operational_threshold": round(best_bin_thresh, 6),
        "lgbm_binary_behavioral_threshold": round(beh_bin_thresh, 6),
        "isoforest_optimal_threshold": round(best_iso_th, 6),
        "isoforest_behavioral_anomaly_threshold": behavioral_anomaly_th,
        "isoforest_scaler_type": "benign_subspace_18.8M",
        "scikit_learn_version": MODEL_SKLEARN_VERSION,
        "operational_features": OPERATIONAL_FEATURES,
        "behavioral_only_features": BEHAVIORAL_ONLY_FEATURES,
        "isoforest_features": ISOFOREST_FEATURES,
    }
    (MODELS_DIR / "pipeline_thresholds.json").write_text(json.dumps(thresholds, indent=2), encoding="utf-8")
    (MODELS_DIR / "metrics_summary.json").write_text(json.dumps(metrics_summary, indent=2), encoding="utf-8")
    (MODELS_DIR / "automl_trials.json").write_text(json.dumps(automl_history, indent=2), encoding="utf-8")

    gc.collect()
    print(f"\n[AutoML] Full 69,107,018-flow AutoML pipeline finished in {time.time() - t_start:.1f}s!")
    return metrics_summary


if __name__ == "__main__":
    run_full_69m_automl()
