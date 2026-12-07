# Hybrid ML-NIDPS Pipeline (Option 1 — Advisory SOC Engine)

A professionally organized, portable, re-trainable network intrusion detection pipeline for flow-level NetFlow telemetry (`APEX-IDS 2026` 69.11M-flow corpus). Predictions and IPS rule templates (`Suricata` / `iptables`) are **advisory only** (`manual_approval_required=True`).

---

## Professional Organized Directory Layout

```text
nidps_pipeline/
├── __init__.py                             # Package exports (NIDPSPipeline, SlidingWindowTracker, preprocess_raw_flows)
├── config.py                               # Single source of truth: paths, split dates, 33/41/45 features, IANA ports, MITRE map
├── iso_subspace.py                         # 6D BenignSubspaceTransformer for Isolation Forest
├── predictor.py                            # Inference engine (NIDPSPipeline + SlidingWindowTracker + Stage 2A Lateral Rule)
├── xai_engine.py                           # Role-Aware TreeSHAP XAI (Tier-1/2/3) + sanitized IPS rule generator
├── README.md
├── requirements.txt
│
├── training/                               # Data Extraction & Model Training
│   ├── __init__.py
│   ├── data_extractor.py                   # Full 69.11M-flow DuckDB extractor (weight=1 minority, weighted majority)
│   ├── attack_data_extractor.py            # Attack-only DuckDB extractor (8 causal 60s window + 4 IANA service-group features)
│   ├── automl_trainer.py                   # Optuna AutoML for Model 1A (Binary LGBM) & Model 2 (Isolation Forest)
│   └── retrain_operational_multiclass.py   # Option 1 Model 1B trainer (4-Class Attack LGBM + TempCal + Multipliers + Conf Gate)
│
├── reporting/                              # Audits, Charts & PDF Generators
│   ├── __init__.py
│   ├── run_security_audit.py               # Unseen-signature, +-15% jitter, IsoForest proxy recall & live 60s stream audit
│   ├── report_charts.py                    # 6 high-DPI PNG chart generators for supervisor reports
│   ├── generate_production_reports.py      # Builds Master Report PDF & Executive Summary PDF
│   └── generate_codebase_defense_pdf.py    # Builds 100-Page AST-verified Codebase & Function Defense Guide PDF
│
├── tests/                                  # Automated Unit & Live 8.45M Verification
│   ├── __init__.py
│   ├── test_pipeline.py                    # Live 30-flow, 9-scenario, batch-vs-single, latency & 8.45M test suite
│   ├── test_inference_hardening.py         # Unit tests for validation, thresholds, IPS sanitization & SlidingWindowTracker
│   ├── test_operational_multiclass_retrain.py # Unit tests for 4-class weighting, temperature scaling & confidence gate
│   └── test_data_extractor.py              # Regression tests for DuckDB extraction & flow conservation
│
├── data/                                   # Extracted train/val/test & attack_train/val/test parquets + metadata
├── models/                                 # Saved .joblib models, pipeline_thresholds.json, metrics_summary.json, security_audit_results.json
└── reports/                                # 3 PDFs (Master, Executive Summary, 100-Page Codebase Defense Guide) + figures/
```

---

## Reproducible Commands

```powershell
# 1. Run all 18 unit tests
.\.venv\Scripts\python.exe -m unittest discover -s nidps_pipeline\tests -p "test_*.py"

# 2. Run live pipeline & full 8.45M test verification
.\.venv\Scripts\python.exe nidps_pipeline\tests\test_pipeline.py

# 3. Retrain Model 1B (Option 1)
.\.venv\Scripts\python.exe nidps_pipeline\training\retrain_operational_multiclass.py

# 4. Run anti-memorization, +-15% jitter & streaming audit
.\.venv\Scripts\python.exe nidps_pipeline\reporting\run_security_audit.py

# 5. Regenerate all 3 PDFs (Master Report, Executive Summary, 100-Page Codebase Defense Guide)
.\.venv\Scripts\python.exe nidps_pipeline\reporting\generate_production_reports.py
.\.venv\Scripts\python.exe nidps_pipeline\reporting\generate_codebase_defense_pdf.py
```
