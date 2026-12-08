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
├── suricata_layer.py                       # Layer 1 Suricata 8.x Npcap integration, EVE parser & dynamic rule manager
├── xai_engine.py                           # Role-Aware TreeSHAP XAI (Tier-1/2/3) + sanitized IPS rule generator
├── README.md
├── requirements.txt
│
├── ingestion/                              # Layer 2: Redis Streams / Memory broker, EVE ingestor & FlowAlertCache
├── inference/                              # Layer 3: Async ML inference worker
├── fusion/                                 # Layer 4: Hybrid Suricata + ML decision fusion engine & worker
├── xai/                                    # Layer 5: Async Role-Aware TreeSHAP worker & role formatter
├── soc_dashboard/                          # Layer 6: FastAPI + WebSocket SIEM, Entra OIDC/RBAC, backup, restore_verify, preflight
├── suricata/                               # Suricata config, Windows launcher, dynamic rules & logs
│
├── training/                               # Data Extraction & Model Training
│   ├── __init__.py
│   ├── data_extractor.py                   # Full 69.11M-flow DuckDB extractor (weight=1 minority, weighted majority)
│   ├── attack_data_extractor.py            # Attack-only DuckDB extractor (8 causal 60s window + 4 IANA service-group features)
│   ├── automl_trainer.py                   # Optuna AutoML for Model 1A (Binary LGBM) & Model 2 (Isolation Forest)
│   └── retrain_operational_multiclass.py   # Option 1 Model 1B trainer (4-Class Attack LGBM + TempCal + Multipliers + Conf Gate)
│
├── tests/                                  # Automated Unit & Live 8.45M Verification (56 unit tests)
│   ├── __init__.py
│   ├── test_pipeline.py                    # Live 30-flow, 9-scenario, batch-vs-single, latency & 8.45M test suite
│   ├── test_inference_hardening.py         # Unit tests for validation, thresholds, IPS sanitization & SlidingWindowTracker
│   ├── test_operational_multiclass_retrain.py # Unit tests for 4-class weighting, temperature scaling & confidence gate
│   ├── test_data_extractor.py              # Regression tests for DuckDB extraction & flow conservation
│   ├── test_suricata_layer.py              # Layer 1 Suricata capabilities, EVE parsing & rule validation tests
│   ├── test_ingestion_layer.py             # Layer 2 Redis/Memory stream & FlowAlertCache tests
│   ├── test_inference_layer.py             # Layer 3 async inference worker tests
│   ├── test_fusion_layer.py                # Layer 4 decision fusion & conflict resolution tests
│   ├── test_xai_layer.py                   # Layer 5 async Role-Aware TreeSHAP tests
│   ├── test_soc_dashboard.py               # Layer 6 SIEM API, OIDC, RBAC, CSRF & readiness gate tests
│   └── test_production_ops.py              # Backup restore_verify, preflight CLI & SafeIPSEnforcer tests
│
├── data/                                   # Extracted train/val/test & attack_train/val/test parquets + metadata
├── models/                                 # Saved .joblib models, pipeline_thresholds.json, metrics_summary.json, security_audit_results.json
└── reports/                                # PDFs (Master, Executive Summary, Codebase Defense Guide, Companion) + figures/
```

Repo-level supporting folders:
- `deploy/windows/` — IIS HTTPS reverse-proxy `web.config`, `production.env.example`, `setup_windows_production.ps1`, `validate_production.ps1`
- `research_paper/` — Manuscript draft (`paper_draft.md`), IEEE LaTeX tables (`tables_ieee.tex`), consolidated metrics (`paper_metrics.json`)
- `start_system/` — Unified 6-layer system launcher (`app.py`, `start_all.ps1`)

---

## Reproducible Commands

```powershell
# 1. Run full unit test suite (56 unit tests)
.\.venv\Scripts\python.exe -m unittest discover -s nidps_pipeline\tests -p "test_*.py"

# 2. Run live pipeline & full 8.45M test verification
.\.venv\Scripts\python.exe nidps_pipeline\tests\test_pipeline.py

# 3. Retrain Model 1A / Model 2 or Model 1B
.\.venv\Scripts\python.exe nidps_pipeline\training\automl_trainer.py
.\.venv\Scripts\python.exe nidps_pipeline\training\retrain_operational_multiclass.py

# 4. Run production preflight & backup/restore verification
.\.venv\Scripts\python.exe -m nidps_pipeline.soc_dashboard.preflight
.\.venv\Scripts\python.exe -m nidps_pipeline.soc_dashboard.backup
.\.venv\Scripts\python.exe -m nidps_pipeline.soc_dashboard.restore_verify
```

## Dashboard security and readiness

The dashboard, **Defense Guard**, currently runs in a **single-operator, loopback-only preview mode**. Its Tier-1/2/3 selector changes explanation detail; it is not authentication or authorization. The launcher rejects non-loopback bind addresses and mutating API actions are disabled by default until a server-side identity provider and authorization layer are configured. `NIDPS_ALLOW_UNAUTHENTICATED_LOCAL_ACTIONS=1` is available only for isolated local development/testing and must not be used for organizational deployment.

The sidebar's **All Logs** view combines fused decisions, raw Suricata EVE events captured from service start, and Defense Guard lifecycle, health-transition, and response-audit events. Records are stored in the local SQLite database and retained for 30 days by default; records older than the configured period are pruned. Set `NIDPS_LOG_RETENTION_DAYS` to a value from 1 to 3650 to change the period. Existing raw `eve.json` history is not backfilled; new EVE lines are archived as they are tailed. Analyst feedback remains in its separate offline-training table.

The health page reports production-readiness gates as evidence, not as a certification or AI-generated score. It verifies active role-bearing Entra sessions, observed HTTPS proxy traffic, Redis AOF status, SQLite integrity, recent verified backups, and a release-specific model-validation report. `READY_FOR_REVIEW` means every implemented gate passed; it is **not** a production certification. Redis fallback, worker errors, and an inactive live sensor are reported as degraded/not verified rather than silently presented as production health.

The operations KPIs are decision-record counts from the last 24 hours, not raw packet/flow totals or open case counts. The threat queue excludes benign decisions by default; benign decisions can still be included for investigation.

## Windows Server deployment gates

The current deployment target is one organization on one Windows Server host, behind IIS HTTPS. This is a single-node design with no automatic failover; the organization must explicitly accept its outage risk and define recovery objectives. Treat the current application as a **production candidate, not production-ready**, until the external controls below are provisioned and the readiness endpoint reports `READY_FOR_REVIEW`.

1. **Run as a dedicated service identity.** Keep Uvicorn bound to `127.0.0.1` and run exactly one application worker; SQLite and the in-process workers are not configured for multi-worker hosting. Configure the service manager to inject production variables from a protected secret source. Do not put client secrets, ingestion tokens, or Redis credentials in source control, a committed `.env`, or shell history.
2. **Configure Microsoft Entra ID.** Register a single-tenant OIDC application with the exact callback `https://<organization-host>/auth/callback`. Create and assign the app roles `DefenseGuard.Tier1`, `DefenseGuard.Tier2`, and `DefenseGuard.Tier3`. Set `NIDPS_PUBLIC_BASE_URL`, `NIDPS_ENTRA_TENANT_ID`, `NIDPS_ENTRA_CLIENT_ID`, and `NIDPS_ENTRA_CLIENT_SECRET` in the protected service environment. The callback rejects users without a role assignment.
3. **Configure IIS and HTTPS.** Install a trusted certificate, URL Rewrite, ARR reverse proxy, and the IIS WebSocket Protocol feature. Proxy to `http://127.0.0.1:8000`, preserve the public `Host`, and overwrite `X-Forwarded-Proto` with `https` (never trust a client-supplied forwarding header). IIS must be the only public listener; firewall the Uvicorn and Redis ports from remote networks. The dashboard only counts HTTPS evidence when the expected host and HTTPS header arrive from loopback.
4. **Use protected Redis ACL credentials and persistence.** Set `NIDPS_STREAM_BACKEND=redis` and `NIDPS_REDIS_URL` to a URL using a named ACL user and a password, for example `rediss://<user>:<url-encoded-password>@<redis-host>:6379/0`. Use an approved Redis-compatible service with AOF enabled, successful AOF writes, network restrictions, and least-privilege ACL permissions for the stream keys and `INFO persistence`. Do not use the unauthenticated local Compose Redis service for production.
5. **Place the database and backups outside the checkout.** Set `NIDPS_DB_PATH` and `NIDPS_BACKUP_DIR` under an administrator-provisioned `C:\ProgramData\DefenseGuard\` directory. Grant access only to the service identity and administrators; protect backup media with BitLocker or equivalent. Schedule the following command at least daily using the same service environment and identity. The command uses SQLite's online backup API, checks the backup with `quick_check`, and prunes only its own dated backup files according to `NIDPS_BACKUP_RETENTION_DAYS`:

   ```powershell
   .\.venv\Scripts\python.exe -m nidps_pipeline.soc_dashboard.backup
   ```

6. **Require release-specific model evidence.** Set `NIDPS_MODEL_VALIDATION_REPORT` to an operator-maintained JSON file outside the repository. It must use schema version `1`, include a release ID and UTC evaluation/approval timestamps, declare an independent test set, include binary false-positive rate, multiclass macro-F1 and per-class recall for `reconnaissance`, `brute-force`, `web-attack`, and `service-probe`, expected calibration error, and identify a human approver. `model_artifacts` must contain the raw SHA-256 hashes of the five loaded files: `lgbm_binary_operational.joblib`, `lgbm_multiclass_operational.joblib`, `isoforest_benign_only.joblib`, `isoforest_scaler.joblib`, and `pipeline_thresholds.json`. The runtime rejects stale reports (older than 180 days) and hash mismatches. A reviewer must define and document acceptable thresholds; this application intentionally does not invent universal SOC thresholds or turn dataset metrics into a production approval.
7. **Verify on the real deployment path.** Sign in through the public HTTPS name, verify each Entra role's allowed/denied actions, verify service ingestion with its bearer credential, check that TLS and Redis persistence show `PASS`, run a backup, and test a restore into an isolated location. Only after a successful full restore and service-resumption test, set `NIDPS_LAST_RESTORE_TEST_AT` to its ISO-8601 UTC completion time; the readiness gate expires that record after 180 days. Set `NIDPS_SINGLE_NODE_RISK_ACCEPTED=true` only after the organization documents its acceptance of the single-host outage risk. Review the model report and live sensor. Do not expose the dashboard to an organization while any required gate is blocked or not verified.

Required production settings also include `NIDPS_ENVIRONMENT=production`, `NIDPS_DASHBOARD_HOST=127.0.0.1`, and a randomly generated `NIDPS_INGEST_TOKEN` of at least 32 characters. Production startup fails closed if Entra, HTTPS origin, external database path, ingestion credential, Redis backend, or named Redis ACL credentials are missing. Readiness also requires a fresh restore-test timestamp and explicit single-node risk acceptance. Actual tenant registration, certificate issuance, IIS configuration, secret provisioning, restore testing, and independent model approval must be completed by the deployment owner; repository code cannot verify those external facts.

### Windows Server deployment templates and verification CLI

- `deploy/windows/iis/web.config` — IIS URL Rewrite + ARR + WebSocket HTTPS reverse-proxy template (forces HTTPS, overwrites `X-Forwarded-Proto` with `https`, proxies to `127.0.0.1:8000`, and adds security headers).
- `deploy/windows/production.env.example` — Placeholder-only template for all required `NIDPS_*` production environment variables (copy outside the repository and protect with NTFS ACLs).
- `deploy/windows/setup_windows_production.ps1` — Provisions `C:\ProgramData\DefenseGuard\` (`data`, `backups`, `config`), applies restricted NTFS ACLs, and registers the daily scheduled backup task.
- `deploy/windows/validate_production.ps1` — Runs production preflight (with optional `-RunBackup` and `-VerifyRestore` switches).
- `.\.venv\Scripts\python.exe -m nidps_pipeline.soc_dashboard.preflight` — Verifies production configuration, Redis ACL/TLS settings, model validation report hashes, backup freshness, restore-test timestamp, and single-node risk acceptance (use `--write-model-report-template <path>` to generate an unapproved schema-v1 report template with real artifact SHA-256 hashes).
- `.\.venv\Scripts\python.exe -m nidps_pipeline.soc_dashboard.restore_verify` — Restores the newest `siem-*.sqlite3` backup into an isolated temporary directory, runs `PRAGMA integrity_check`, and verifies table row counts via `SIEMStore`.
