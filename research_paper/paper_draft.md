# Defense Guard: A Six-Layer Hybrid Suricata and Calibrated Machine Learning NIDPS with Causal Windowing, Role-Aware TreeSHAP XAI, and Advisory IPS

**Generated:** 2026-12-08T08:27:48.215215Z  
**Corpus:** APEX-IDS 2026 (69,107,018 flows; strict temporal split)

---

## Abstract

Network Intrusion Detection and Prevention Systems (NIDPS) face a persistent tension between the low false-positive precision of signature engines such as Suricata and the generalization capability of machine learning (ML) models on encrypted, obfuscated, or zero-day traffic. We present **Defense Guard**, a six-layer hybrid Suricata + ML-NIDPS evaluated on the 69.11M-flow `APEX-IDS 2026` corpus under a strict temporal split (50,067,321 training, 10,594,247 validation, and 8,445,450 future test flows). Our operational architecture combines: (1) a 33-feature LightGBM binary detector (**Model 1A**), achieving **99.73% accuracy**, **0.9977 F1**, **0.999931 ROC-AUC**, and **0.30% FPR** on 8.45M future flows; (2) a temperature-scaled ($T = 0.5309$) 45-feature LightGBM attack classifier (**Model 1B**) with causal 60-second sliding-window features, improving multiclass macro-F1 from **0.7053** (without window features) to **0.9296** (**98.84% accuracy** across 4.95M attack flows); (3) a benign-only Isolation Forest (**Model 2**) operating over a 6D benign subspace transformer, reducing unsupervised FPR from **6.00%** to **0.61%** (**0.998055 ROC-AUC**); (4) a deterministic conflict-free Decision Fusion Engine; (5) asynchronous Role-Aware TreeSHAP explainability (Tier 1/2/3); and (6) an advisory-only Safe IPS Enforcer backed by Entra ID OIDC/RBAC and fail-closed readiness gates. Under unseen-signature evaluation, Models 1A and 1B achieve **99.42%** and **98.48%** accuracy respectively, while maintaining **98.93%** prediction stability under $\pm 15\%$ adversarial feature jitter. Live 6-layer benchmarking demonstrates sub-millisecond parsing and fusion (**0.028 ms** and **0.029 ms** median) and **145,178.3 flows/s** batch throughput.

**Keywords:** Network Intrusion Detection, Hybrid NIDPS, Suricata, LightGBM, Isolation Forest, Causal Window Features, Temperature Calibration, Explainable AI, TreeSHAP, Decision Fusion.

---

## 1. Introduction & Contributions

Signature-based NIDS engines (e.g., Suricata) provide deterministic, auditable detection for known payloads, yet struggle against encrypted flows, polymorphic variants, and novel behavioral scans. Conversely, standalone ML detectors often suffer from high false-positive rates in operational SOCs, lack calibrated uncertainty, and emit opaque verdicts that analysts cannot safely act upon.

**Contributions:**
1. **Strict Temporal Evaluation at Scale:** We evaluate all models on 69,107,018 flows from `APEX-IDS 2026` using chronological train/validation/test splits without random row leakage.
2. **Causal 60-Second Window & 6D Subspace Engineering:** We demonstrate via ablation that 8 causal 60-second sliding-window features raise 4-class attack macro-F1 from `0.7053` to `0.9296`, while a 6D BenignSubspaceTransformer lowers Isolation Forest FPR by ~10x (`6.00%` $\rightarrow$ `0.61%`).
3. **Calibrated Hybrid Fusion with Guardrails:** We integrate temperature scaling ($T = 0.5309$), a confidence abstention gate, reserved ML SID isolation (`9001000-9001099`), and deterministic conflict resolution between Suricata and ML.
4. **Role-Aware TreeSHAP & Operational Hardening:** We deliver Tier-1/2/3 XAI explanations, sanitized advisory-only IPS rules, and an enterprise SIEM dashboard with Entra OIDC, RBAC, CSRF protection, and auditable readiness gates.

---

## 2. System Architecture

Defense Guard implements a decoupled six-layer streaming pipeline:
- **Layer 1 (Network Sensor):** Live Suricata 8.x Npcap packet capture emitting `eve.json` flow and alert records.
- **Layer 2 (Durable Stream Ingestion):** Redis Streams (`nidps:flows`, `nidps:alerts`) with bounded `FlowAlertCache` correlation and memory fallback for isolated testing.
- **Layer 3 (ML Inference Engine):** Shared `NIDPSPipeline` executing Model 1A (Binary LGBM), Model 1B (4-Class Operational LGBM), Model 2 (Benign-Only Isolation Forest), and Stage 2A lateral-movement rule.
- **Layer 4 (Decision Fusion):** `DecisionFusionEngine` correlating Suricata alerts with ML verdicts, deduplicating alert storms, and computing composite risk scores.
- **Layer 5 (Async Role-Aware XAI):** `AsyncXAIWorker` generating Tier-1 (SOC triage), Tier-2 (incident responder), and Tier-3 (threat hunter + sanitized rule) TreeSHAP explanations.
- **Layer 6 (Enterprise SIEM & Safe IPS):** FastAPI + WebSocket dashboard with SQLite WAL persistence, Entra OIDC authentication, server-side RBAC, and human-approved rule enforcement.

*Architecture Figures:*
- `nidps_pipeline/reports/figures/six_layer_nidps_architecture.png`
- `nidps_pipeline/reports/figures/suricata_ml_nidps_architecture.png`
- `nidps_pipeline/reports/figures/production_realtime_nidps_architecture.png`

---

## 3. Methodology

### 3.1 Temporal Dataset Split & Preprocessing
The `APEX-IDS 2026` corpus (69,107,018 weighted flows) is partitioned chronologically into Train (50,067,321), Validation (10,594,247), and Future Test (8,445,450: 3,490,464 benign and 4,954,986 attack flows). Missing/malformed fields and sub-microsecond durations are sanitized deterministically before feature extraction.

### 3.2 Detection, Calibration & Fusion
- **Model 1A (33 features):** Binary LightGBM tuned via Optuna (`num_leaves=106`, `max_depth=11`, threshold `0.40263`).
- **Model 1B (45 features):** Operational 4-class LightGBM (`reconnaissance`, `brute-force`, `web-attack`, `service-probe`) combining 33 base features, 4 IANA service-group indicators, and 8 causal 60-second window features, calibrated with temperature $T = 0.5309$, class multipliers `[1.0, 1.5, 0.418622, 1.120655]`, and confidence gate `0.5`.
- **Model 2 (6D Subspace Isolation Forest):** Trained exclusively on benign flows (`F1` threshold `0.70428`, validation-capped anomaly escalation threshold `0.799815`).
- **Decision Fusion Guardrails:** ML-generated Suricata SIDs (`9001000-9001099`) are never treated as independent signature confirmation; all IPS rules remain `ADVISORY_ONLY` with `manual_approval_required=True`.

---

## 4. Experimental Setup & Reproducibility

All experiments and operational checks are reproducible via the active repository scripts (`nidps_pipeline/tests/test_pipeline.py`, `python -m unittest discover -s nidps_pipeline/tests -p "test_*.py"`, `nidps_pipeline/training/retrain_operational_multiclass.py`, and `python -m nidps_pipeline.soc_dashboard.preflight`), backed by archived evaluation artifacts (`nidps_pipeline/models/metrics_summary.json`, `nidps_pipeline/models/security_audit_results.json`, and `nidps_pipeline/reports/live_validation_results.json`). Exact artifact tables are exported in `research_paper/tables_ieee.tex` and `research_paper/paper_metrics.json`.

---

## 5. Quantitative Results & Ablation Studies

### 5.1 Overall Detection on 8,445,450 Future Flows

| Model / Stage | Accuracy | Precision | Recall | F1 | ROC-AUC | FPR |
|---|---:|---:|---:|---:|---:|---:|
| Model 1A (Binary LGBM) | 99.73% | 99.79% | 99.76% | 0.9977 | 0.999931 | 0.30% |
| Model 2 (IsoForest Baseline) | 96.03% | 95.84% | 97.46% | 0.9664 | 0.984809 | 6.00% |
| Model 2 (IsoForest 6D Subspace) | 99.24% | 99.57% | 99.14% | 0.9935 | 0.998055 | 0.61% |
| Hybrid ML Fusion (LGBM + Iso) | 99.72% | 99.76% | 99.76% | 0.9976 | — | 0.34% |

*Figures:* `fig2_model1a_performance.png`, `fig5_model2_isoforest.png`, `fig3_before_after_upgrade.png`.

### 5.2 Model 1B Per-Class Attack Classification (4,954,597 Attack Flows)

| Attack Class | Support | Precision | Recall | F1 | PR-AUC |
|---|---:|---:|---:|---:|---:|
| Reconnaissance | 4,677,914 | 99.31% | 99.46% | 0.9938 | 0.9988 |
| Brute-Force | 77,231 | 99.80% | 77.51% | 0.8726 | 0.8079 |
| Web-Attack | 140,969 | 83.65% | 90.77% | 0.8707 | 0.9385 |
| Service-Probe | 58,483 | 99.60% | 96.74% | 0.9815 | 0.9714 |
| **Macro Average** | **4,954,597** | **95.59%** | **91.12%** | **0.9296** | **0.9292** |

### 5.3 Feature & Architecture Ablation

| Configuration | Features | Accuracy | F1 / Macro-F1 |
|---|---:|---:|---:|
| Port-Free Behavioral Binary | 28 | 99.62% | 0.9968 |
| Full Operational Binary (Model 1A) | 33 | 99.73% | 0.9977 |
| Port-Free Behavioral Multiclass (6-cls) | 28 | 95.26% | 0.5129 |
| No-60s-Window Multiclass (4-cls) | 41 | 96.84% | 0.7053 |
| Full Operational Multiclass (Model 1B) | 45 | 98.84% | 0.9296 |

*Figures:* `fig3_model1b_before_after.png`, `fig4_model1b_per_class_metrics.png`, `fig11_calibration_and_gate.png`, `fig10_shap_global_importance.png`.

---

## 6. Robustness, Unseen-Signature Generalization & Zero-Day Proxy Recall

- **Unseen-Signature Generalization:** Model 1A achieves **99.42% accuracy** (`F1 = 0.9531`) on 661,217 unseen-signature flows; Model 1B achieves **98.48% accuracy** (`Macro-F1 = 0.8948`) on 4,623,782 flows.
- **Adversarial $\pm 15\%$ Feature Jitter (50,000 rows):** **98.93%** prediction stability and **98.72%** noisy accuracy.
- **Zero-Day Proxy Recall (Unsupervised IsoForest):** Overall unseen-signature ROC-AUC of **0.9822**, with F1-threshold recall of **99.33%** (reconnaissance), **96.14%** (brute-force), **93.90%** (web-attack), **99.89%** (service-probe), and **100.00%** (lateral-movement).

*Figure:* `fig7_anti_memorization_proof.png`.

---

## 7. Live 6-Layer Latency, Conflict Resolution & Operational Security Hardening

### 7.1 Live Stage-by-Stage Latency ($n = 60$ flows)

| Stage | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| L1/L2 EVE Parse & Extract | 0.031 | 0.028 | 0.047 | 0.054 |
| L3 ML Inference (No XAI) | 1.275 | 1.209 | 2.001 | 2.228 |
| L4 Decision Fusion | 0.037 | 0.029 | 0.052 | 0.154 |
| L5 Inference + Role-Aware TreeSHAP | 1.297 | 1.185 | 1.927 | 2.377 |

### 7.2 Hybrid Conflict-Resolution Matrix

| Scenario | Suricata | ML Verdict | Final Verdict | Severity | Recommended Action | Conflict Resolved |
|---|---|---|---|---|---|---|
| Suricata Alert + ML Known Attack | `ALERT` | `KNOWN_ATTACK` | `DUAL_CONFIRMED_ATTACK` | CRITICAL | `RECOMMEND_IPS_DROP` | False |
| Suricata Clean + ML Known Attack | `CLEAN` | `KNOWN_ATTACK` | `ML_EVASION_ATTACK` | HIGH | `RECOMMEND_IDS_ALERT_RATE_LIMIT` | False |
| Suricata Alert + ML Benign | `ALERT` | `BENIGN` | `PAYLOAD_SIGNATURE_ALERT` | HIGH | `ESCALATE_TIER2_TRIAGE` | True |
| Suricata Clean + ML Behavioral Anomaly | `CLEAN` | `BEHAVIORAL_ANOMALY` | `ZERO_DAY_SUSPECT` | MEDIUM | `REVIEW_BEHAVIORAL_ANOMALY` | False |
| Suricata Clean + ML Benign | `CLEAN` | `BENIGN` | `BENIGN` | INFO | `ALLOW` | False |

*Figure:* `fig12_latency_and_hardening.png`.

---

## 8. Threats to Validity & Limitations

1. **30-Flow Spot-Check Multiclass Overlap:** While Model 1B achieves `98.84%` accuracy across 4.95M attack flows, a balanced 30-flow spot check in `live_validation_results.json` yielded `30/30` binary accuracy (`100.0%`) and `23/30` multiclass accuracy (`76.7%`), reflecting feature overlap between short-lived reconnaissance and web/brute-force probes at individual-flow granularity.
2. **Compressed-Split `unseen_attacker_recall`:** As recorded in `metrics_summary.json`, `unseen_attacker_recall` is `null` because the compressed parquet split aggregates flow weights via `ANY_VALUE(src_ip)` per feature-label group.
3. **Single-Node Deployment Scope:** Layer 6 uses single-worker Uvicorn + SQLite WAL behind an IIS HTTPS reverse proxy, which provides no automatic multi-node failover.
4. **Advisory-Only Enforcement:** Automated IPS blocking is intentionally disabled by default (`manual_approval_required=True`) to prevent false-positive self-DoS in production networks.

---

## 9. Conclusion & Future Work

Defense Guard demonstrates that combining deterministic Suricata telemetry with temporally validated, calibrated LightGBM models, a 6D-subspace Isolation Forest, and Role-Aware TreeSHAP yields high detection fidelity (`99.73%` accuracy, `0.30%` FPR) alongside transparent SOC governance. Future work includes multi-sensor distributed stream aggregation, active-learning analyst feedback loops, and packet-level payload embeddings for encrypted C2 attribution.

---

## 10. Artifact & Reproducibility Checklist

- `nidps_pipeline/models/metrics_summary.json` — Full 69.11M-flow train/val/test and ablation metrics.
- `nidps_pipeline/models/security_audit_results.json` — Unseen-signature, $\pm 15\%$ jitter, and zero-day proxy audit.
- `nidps_pipeline/reports/live_validation_results.json` — Batch determinism, latency, and E2E verification.
- `research_paper/paper_metrics.json` — Consolidated machine-readable paper metrics + live 6-layer benchmark.
- `research_paper/tables_ieee.tex` — Seven IEEE `booktabs` LaTeX tables.
- `research_paper/paper_draft.md` — Complete manuscript draft.
