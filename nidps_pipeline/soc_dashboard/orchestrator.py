"""
Unified 6-Layer Pipeline Orchestrator connecting L1 -> L2 -> L3 -> L4 -> L5 -> L6.
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from fusion import DecisionFusionWorker, FusionConfig
from inference import InferenceConfig, MLInferenceWorker
from ingestion import EveIngestor, IngestionConfig, StreamBroker, create_broker
from predictor import ATTACK_ML_CLASS_NAMES, NIDPSPipeline
from suricata_layer import SuricataEngine
from xai import AsyncXAIWorker, XAIConfig

from .config import DashboardConfig
from .enforcer import SafeIPSEnforcer
from .store import SIEMStore


class PipelineOrchestrator:
    """Coordinates all 6 layers of the Hybrid Suricata + ML-NIDPS SIEM system."""

    def __init__(
        self,
        dashboard_config: Optional[DashboardConfig] = None,
        ingestion_config: Optional[IngestionConfig] = None,
        broker: Optional[StreamBroker] = None,
        pipeline_with_xai: Optional[NIDPSPipeline] = None,
        suricata_engine: Optional[SuricataEngine] = None,
    ) -> None:
        self.dashboard_config = dashboard_config or DashboardConfig()
        self.ingestion_config = ingestion_config or IngestionConfig()
        if self.dashboard_config.production_mode:
            if self.ingestion_config.backend != "redis":
                raise ValueError("Production mode requires the Redis stream backend.")
            self.ingestion_config.validate_production_security()
        self.broker = broker or create_broker(self.ingestion_config)
        self.suricata = suricata_engine or SuricataEngine()

        # Single shared pre-loaded NIDPSPipeline (with XAI + 60s Window) saves RAM & startup time
        self.pipeline = pipeline_with_xai or NIDPSPipeline(enable_xai=True, enable_window_state=True)
        self._model_artifact_hashes = self._fingerprint_model_artifacts()

        self.ingestor = EveIngestor(config=self.ingestion_config, broker=self.broker)
        self.ml_worker = MLInferenceWorker(
            config=InferenceConfig(),
            ingestion_config=self.ingestion_config,
            broker=self.broker,
            pipeline=self.pipeline,
        )
        self.fusion_worker = DecisionFusionWorker(
            config=FusionConfig(),
            ingestion_config=self.ingestion_config,
            broker=self.broker,
            alert_cache=self.ingestor.alert_cache,
        )
        self.xai_worker = AsyncXAIWorker(
            config=XAIConfig(),
            ingestion_config=self.ingestion_config,
            broker=self.broker,
            pipeline=self.pipeline,
        )
        self.store = SIEMStore(
            self.dashboard_config.db_path,
            log_retention_days=self.dashboard_config.log_retention_days,
        )
        self.enforcer = SafeIPSEnforcer(
            config=self.dashboard_config,
            store=self.store,
            suricata_engine=self.suricata,
        )
        self._eve_offset: int = 0
        self._eve_inode: Optional[int] = None
        self._last_health_signature: Optional[Tuple[Any, ...]] = None
        self._last_backup_signature: Optional[Tuple[str, int, int]] = None
        self._last_backup_integrity: Optional[str] = None
        self.seek_eve_to_end()

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as file_handle:
            for chunk in iter(lambda: file_handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _fingerprint_model_artifacts(self) -> Dict[str, str]:
        filenames = (
            "lgbm_binary_operational.joblib",
            "lgbm_multiclass_operational.joblib",
            "isoforest_benign_only.joblib",
            "isoforest_scaler.joblib",
            "pipeline_thresholds.json",
        )
        model_dir = Path(self.pipeline.models_dir)
        return {
            filename: self._sha256_file(model_dir / filename)
            for filename in filenames
            if (model_dir / filename).is_file()
        }

    @staticmethod
    def _parse_utc_timestamp(value: Any) -> Optional[float]:
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc).timestamp()

    def _model_validation_check(self) -> Dict[str, str]:
        report_path = self.dashboard_config.model_validation_report
        if report_path is None:
            return {
                "name": "Model validation and calibration",
                "status": "BLOCKED",
                "evidence": (
                    "No release-specific approved validation report is configured. "
                    "Runtime model loading and dataset metrics do not establish deployment readiness."
                ),
            }
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            return {
                "name": "Model validation and calibration",
                "status": "BLOCKED",
                "evidence": f"Validation report cannot be read ({type(exc).__name__}).",
            }
        if not isinstance(report, dict):
            reason = "Report must be a JSON object."
        elif report.get("schema_version") != 1:
            reason = "Report schema_version must be 1."
        elif not isinstance(report.get("release_id"), str) or not report["release_id"].strip():
            reason = "Report release_id is missing."
        elif report.get("model_artifacts") != self._model_artifact_hashes:
            reason = "Report artifact SHA-256 values do not match the loaded model release."
        else:
            dataset = report.get("dataset")
            metrics = report.get("metrics")
            approval = report.get("approval")
            if (
                not isinstance(dataset, dict)
                or not dataset.get("dataset_id")
                or dataset.get("independent_test_set") is not True
            ):
                reason = "An identified, independent test set is required."
            elif not isinstance(metrics, dict):
                reason = "Report metrics are missing."
            elif not isinstance(metrics.get("binary"), dict):
                reason = "Binary detection metrics are missing."
            elif not isinstance(metrics.get("multiclass"), dict):
                reason = "Multiclass metrics are missing."
            elif not isinstance(metrics.get("calibration"), dict):
                reason = "Calibration metrics are missing."
            elif not isinstance(approval, dict) or approval.get("status") != "approved":
                reason = "A human reviewer must approve this release."
            elif not isinstance(approval.get("reviewer"), str) or not approval["reviewer"].strip():
                reason = "The approving reviewer must be identified."
            else:
                binary_fpr = metrics["binary"].get("false_positive_rate")
                macro_f1 = metrics["multiclass"].get("macro_f1")
                class_recall = metrics["multiclass"].get("per_class_recall")
                calibration_error = metrics["calibration"].get("expected_calibration_error")
                values = [binary_fpr, macro_f1, calibration_error]
                if (
                    not isinstance(class_recall, dict)
                    or set(class_recall) != set(ATTACK_ML_CLASS_NAMES)
                    or any(not isinstance(value, (int, float)) for value in values)
                    or any(not math.isfinite(float(value)) or not 0 <= float(value) <= 1 for value in values)
                    or any(
                        not isinstance(value, (int, float))
                        or not math.isfinite(float(value))
                        or not 0 <= float(value) <= 1
                        for value in class_recall.values()
                    )
                ):
                    reason = "False-positive, per-class recall, macro-F1, and calibration metrics must be in [0, 1]."
                else:
                    evaluated_at = self._parse_utc_timestamp(report.get("evaluated_at"))
                    approved_at = self._parse_utc_timestamp(approval.get("approved_at"))
                    now = time.time()
                    if evaluated_at is None or approved_at is None:
                        reason = "Evaluation and approval timestamps must be ISO-8601 UTC values."
                    elif evaluated_at > now or approved_at > now:
                        reason = "Evaluation or approval timestamp is in the future."
                    elif now - evaluated_at > 180 * 24 * 60 * 60:
                        reason = "Validation evidence is older than 180 days."
                    else:
                        return {
                            "name": "Model validation and calibration",
                            "status": "PASS",
                            "evidence": (
                                f"Approved release {report['release_id']} matches the loaded model hashes "
                                "and includes independent per-class, false-positive, and calibration metrics."
                            ),
                        }
        return {
            "name": "Model validation and calibration",
            "status": "BLOCKED",
            "evidence": reason,
        }

    def _backup_check(self) -> Dict[str, str]:
        backup_dir = self.dashboard_config.backup_dir
        if backup_dir is None:
            return {
                "name": "Database backup",
                "status": "BLOCKED",
                "evidence": "NIDPS_BACKUP_DIR is not configured.",
            }
        try:
            backups = [
                path for path in backup_dir.glob("siem-*.sqlite3")
                if path.is_file() and path.stat().st_size > 0
            ]
            newest = max(backups, key=lambda path: path.stat().st_mtime, default=None)
            if newest is None:
                evidence = "No non-empty scheduled SQLite backup was found."
                status = "BLOCKED"
            else:
                backup_stat = newest.stat()
                age_seconds = time.time() - backup_stat.st_mtime
                signature = (
                    str(newest.resolve()),
                    backup_stat.st_size,
                    backup_stat.st_mtime_ns,
                )
                if signature != self._last_backup_signature:
                    connection = sqlite3.connect(f"{newest.resolve().as_uri()}?mode=ro", uri=True)
                    try:
                        result = connection.execute("PRAGMA quick_check").fetchone()
                        self._last_backup_integrity = str(result[0]) if result else "unknown"
                    finally:
                        connection.close()
                    self._last_backup_signature = signature
                if age_seconds < -300:
                    evidence = "Newest backup timestamp is more than five minutes in the future."
                    status = "NOT_VERIFIED"
                elif age_seconds > 26 * 60 * 60:
                    evidence = "Newest backup is older than the 26-hour freshness limit."
                    status = "BLOCKED"
                elif not self._last_backup_integrity or self._last_backup_integrity.lower() != "ok":
                    evidence = (
                        "Newest backup failed SQLite quick_check: "
                        f"{self._last_backup_integrity or 'unknown'}."
                    )
                    status = "FAIL"
                else:
                    evidence = (
                        f"Newest verified backup is {age_seconds / 3600:.1f} hours old; "
                        "its SQLite quick_check passed."
                    )
                    status = "PASS"
        except sqlite3.DatabaseError as exc:
            evidence = f"Newest backup failed SQLite quick_check ({type(exc).__name__})."
            status = "FAIL"
        except OSError as exc:
            evidence = f"Backup directory could not be inspected ({type(exc).__name__})."
            status = "NOT_VERIFIED"
        return {"name": "Database backup", "status": status, "evidence": evidence}

    def _restore_test_check(self) -> Dict[str, str]:
        tested_at = self._parse_utc_timestamp(self.dashboard_config.last_restore_test_at)
        now = time.time()
        if tested_at is None:
            status = "BLOCKED"
            evidence = "No operator-recorded full restore test is configured."
        elif tested_at > now:
            status = "NOT_VERIFIED"
            evidence = "The recorded restore test timestamp is in the future."
        elif now - tested_at > 180 * 24 * 60 * 60:
            status = "BLOCKED"
            evidence = "The recorded restore test is older than 180 days."
        else:
            tested_date = datetime.fromtimestamp(tested_at, timezone.utc).isoformat()
            status = "PASS"
            evidence = f"Operator-recorded full restore test completed at {tested_date}."
        return {"name": "Disaster recovery restore test", "status": status, "evidence": evidence}

    def seek_eve_to_end(self) -> None:
        """Start tailing live `eve.json` from its current end (skips stale historical logs)."""
        eve_path = self.suricata.config.eve_path
        if eve_path.is_file():
            st = eve_path.stat()
            self._eve_offset = st.st_size
            self._eve_inode = getattr(st, "st_ino", None)
        else:
            self._eve_offset = 0
            self._eve_inode = None

    def read_new_eve_lines(self, max_lines: int = 512) -> List[str]:
        """Non-blocking read of newly appended complete JSONL lines from `eve.json`."""
        eve_path = self.suricata.config.eve_path
        if not eve_path.is_file():
            return []

        st = eve_path.stat()
        cur_inode = getattr(st, "st_ino", None)
        if self._eve_inode is not None and cur_inode != self._eve_inode:
            self._eve_offset = 0
        elif st.st_size < self._eve_offset:
            self._eve_offset = 0
        self._eve_inode = cur_inode

        if st.st_size <= self._eve_offset:
            return []

        lines: List[str] = []
        with eve_path.open("r", encoding="utf-8", errors="ignore") as fh:
            fh.seek(self._eve_offset)
            while len(lines) < max_lines:
                line = fh.readline()
                if not line or not line.endswith("\n"):
                    break
                self._eve_offset = fh.tell()
                lines.append(line)
        return lines

    def start_live_suricata(self, interface: str = "auto") -> Dict[str, Any]:
        """Start Layer 1 Suricata live capture cleanly without crashing on permission errors."""
        if self.suricata.is_running():
            result = {"running": True, "pid": self.suricata.status().get("pid"), "message": "Already running"}
            self.store.save_system_log(
                "INFO", "suricata", "sensor_start_requested", result["message"], result
            )
            return result
        resolved = self.suricata.resolve_interface(interface)
        pid = self.suricata.start_live(interface=resolved, mode="ids")
        # Brief 1.0s health check to detect immediate non-Admin Npcap exit
        time.sleep(1.0)
        if not self.suricata.is_running():
            code = self.suricata.stop()
            result = {
                "running": False,
                "pid": None,
                "device": resolved,
                "exit_code": code,
                "message": (
                    "Suricata exited immediately (on Windows, live Npcap capture requires "
                    "running PowerShell as Administrator)."
                ),
            }
            self.store.save_system_log(
                "ERROR", "suricata", "sensor_start_failed", result["message"], result
            )
            return result
        result = {"running": True, "pid": pid, "device": resolved, "message": "Live capture active"}
        self.store.save_system_log(
            "INFO", "suricata", "sensor_started", result["message"], result
        )
        return result

    def stop_live_suricata(self) -> Dict[str, Any]:
        """Stop Layer 1 Suricata live capture if running."""
        was_running = self.suricata.is_running()
        code = self.suricata.stop()
        result = {"running": False, "was_running": was_running, "exit_code": code}
        self.store.save_system_log(
            "WARNING" if was_running else "INFO",
            "suricata",
            "sensor_stopped" if was_running else "sensor_stop_requested",
            "Live sensor stopped." if was_running else "Live sensor was already stopped.",
            result,
        )
        return result

    def process_eve_lines(self, lines: List[str]) -> Dict[str, Any]:
        """Push Suricata `eve.json` lines through L2 -> L3 -> L4 -> L5 -> L6 SIEMStore."""
        self.store.save_network_event_logs(lines)
        for line in lines:
            self.ingestor.ingest_line(line)

        while self.ml_worker.run_once():
            pass

        decisions: List[Dict[str, Any]] = []
        while True:
            batch = self.fusion_worker.run_once()
            if not batch:
                break
            for dec in batch:
                self.store.save_decision(dec)
                decisions.append(dec)

        xai_bundles: List[Dict[str, Any]] = []
        while True:
            x_batch = self.xai_worker.run_once()
            if not x_batch:
                break
            for bundle in x_batch:
                self.store.save_xai_bundle(bundle)
                xai_bundles.append(bundle)

        return {
            "ingested_lines": len(lines),
            "decisions": decisions,
            "xai_bundles": xai_bundles,
        }

    def system_health(self) -> Dict[str, Any]:
        """Return live status across all 6 layers."""
        sur_status = self.suricata.status()
        layer2 = self.ingestor.metrics()
        layer3 = self.ml_worker.metrics()
        layer4 = self.fusion_worker.metrics()
        layer5 = self.xai_worker.metrics()
        layers = {
            "layer1_suricata": {
                "ready": bool(sur_status.get("binary_path")),
                "version": (sur_status.get("capabilities") or {}).get("version"),
                "npcap": (sur_status.get("capabilities") or {}).get("npcap"),
                "running_live": sur_status.get("running", False),
            },
            "layer2_ingestion": layer2,
            "layer3_ml_inference": layer3,
            "layer4_decision_fusion": layer4,
            "layer5_async_xai": layer5,
            "layer6_siem_dashboard": {
                "db_path": (
                    "external_sqlite"
                    if self.dashboard_config.production_mode
                    else str(self.dashboard_config.db_path)
                ),
                "kpis": self.store.summary_kpis(),
            },
        }

        errors = sum(
            int(layer.get("errors", 0) or 0)
            for layer in (layer2, layer3, layer4, layer5)
        )
        fallback_reason = (layer2.get("broker_health") or {}).get("fallback_reason")
        warnings = []
        if fallback_reason:
            warnings.append(f"Stream broker is using fallback mode: {fallback_reason}")
        if errors:
            warnings.append(f"{errors} worker error(s) have been recorded.")
        if not sur_status.get("running", False):
            warnings.append("Live Suricata capture is not active.")
        health_signature = (
            "degraded" if warnings else "healthy",
            layer2.get("backend"),
            fallback_reason,
            errors,
            bool(sur_status.get("running", False)),
        )
        if health_signature != self._last_health_signature:
            self.store.save_system_log(
                "WARNING" if warnings else "INFO",
                "health_monitor",
                "runtime_status_changed",
                f"Defense Guard runtime status is {health_signature[0]}.",
                {
                    "status": health_signature[0],
                    "backend": layer2.get("backend"),
                    "worker_errors": errors,
                    "sensor_running": bool(sur_status.get("running", False)),
                    "warnings": warnings,
                },
            )
            self._last_health_signature = health_signature

        loopback_hosts = {"127.0.0.1", "::1", "localhost"}
        remote_binding = self.dashboard_config.host.strip().lower() not in loopback_hosts
        broker_health = layer2.get("broker_health") or {}
        authenticated_sessions = self.store.count_authenticated_sessions()
        role_session_ready = (
            self.dashboard_config.production_mode
            and self.dashboard_config.oidc_configured
            and authenticated_sessions > 0
        )
        tls_age = time.time() - self.dashboard_config.last_tls_proxy_verified_at
        tls_recent = 0 <= tls_age <= 15 * 60
        try:
            db_integrity = self.store.database_integrity()
            db_integrity_status = "PASS" if db_integrity.lower() == "ok" else "FAIL"
            db_integrity_evidence = f"SQLite quick_check: {db_integrity}."
        except sqlite3.DatabaseError as exc:
            db_integrity_status = "FAIL"
            db_integrity_evidence = f"SQLite quick_check failed ({type(exc).__name__})."

        if layer2.get("backend") != "redis" or fallback_reason:
            broker_status = "BLOCKED"
            broker_evidence = f"Active backend: {layer2.get('backend', 'unknown')}."
        elif not broker_health.get("connected"):
            broker_status = "FAIL"
            broker_evidence = "Redis is not connected."
        elif broker_health.get("persistence_error"):
            broker_status = "BLOCKED"
            broker_evidence = "Redis persistence status is unavailable; grant the required INFO permission."
        elif not broker_health.get("aof_enabled"):
            broker_status = "BLOCKED"
            broker_evidence = "Redis AOF persistence is not enabled."
        elif broker_health.get("aof_last_write_status") != "ok":
            broker_status = "FAIL"
            broker_evidence = "Redis reports an unsuccessful or unknown AOF write status."
        else:
            broker_status = "PASS"
            broker_evidence = "Redis is connected, AOF is enabled, and its last write succeeded."

        checks = [
            {
                "name": "Server-side authentication",
                "status": "PASS" if role_session_ready else "BLOCKED",
                "evidence": (
                    f"Entra OIDC is configured; {authenticated_sessions} active role-validated session(s)."
                    if role_session_ready
                    else "Entra OIDC and at least one role-validated session are required."
                ),
            },
            {
                "name": "Entra role authorization",
                "status": "PASS" if role_session_ready else "BLOCKED",
                "evidence": (
                    "At least one active session was created only after validating an assigned Defense Guard app role."
                    if role_session_ready
                    else "Tier 1/2/3 Entra app roles must be configured, assigned, and validated at sign-in."
                ),
            },
            {
                "name": "Dashboard network binding",
                "status": "BLOCKED" if remote_binding else "PASS",
                "evidence": (
                    "Dashboard is loopback-bound; public access must terminate at the trusted reverse proxy."
                    if not remote_binding
                    else "Dashboard is bound to a non-loopback interface."
                ),
            },
            {
                "name": "TLS termination",
                "status": "PASS" if tls_recent else "NOT_VERIFIED",
                "evidence": (
                    "HTTPS proxy traffic with the configured host was observed within the last 15 minutes."
                    if tls_recent
                    else "No recent trusted HTTPS reverse-proxy request has been observed."
                ),
            },
            {
                "name": "Durable stream broker",
                "status": broker_status,
                "evidence": broker_evidence,
            },
            {
                "name": "SQLite database integrity",
                "status": db_integrity_status,
                "evidence": db_integrity_evidence,
            },
            self._backup_check(),
            self._restore_test_check(),
            self._model_validation_check(),
            {
                "name": "Service ingestion credential",
                "status": (
                    "PASS"
                    if self.dashboard_config.production_mode
                    and len(self.dashboard_config.ingest_token) >= 32
                    else "BLOCKED"
                ),
                "evidence": (
                    "A minimum 32-character bearer credential is configured for service ingestion."
                    if self.dashboard_config.production_mode
                    and len(self.dashboard_config.ingest_token) >= 32
                    else "Production service ingestion requires NIDPS_INGEST_TOKEN with at least 32 characters."
                ),
            },
            {
                "name": "Single-node availability risk",
                "status": (
                    "PASS"
                    if self.dashboard_config.production_mode
                    and self.dashboard_config.single_node_risk_accepted
                    else "BLOCKED"
                ),
                "evidence": (
                    "The organization has acknowledged that this single-host deployment has no automatic failover."
                    if self.dashboard_config.production_mode
                    and self.dashboard_config.single_node_risk_accepted
                    else "Document and accept the single-host outage risk before production use."
                ),
            },
            {
                "name": "Worker errors",
                "status": "PASS" if errors == 0 else "FAIL",
                "evidence": f"{errors} worker error(s) recorded.",
            },
            {
                "name": "Live network sensor",
                "status": "PASS" if sur_status.get("running", False) else "NOT_VERIFIED",
                "evidence": "Live Suricata capture is active."
                if sur_status.get("running", False)
                else "No live sensor is active; offline/replay operation is still possible.",
            },
        ]
        readiness_status = (
            "READY_FOR_REVIEW"
            if all(check["status"] == "PASS" for check in checks)
            else "NOT_PRODUCTION_READY"
        )

        return {
            "status": "degraded" if warnings else "healthy",
            "warnings": warnings,
            "production_readiness": {
                "status": readiness_status,
                "checks": checks,
            },
            "security": {
                "authentication": "entra_oidc" if self.dashboard_config.oidc_configured else "not_configured",
                "configured_bind_host": self.dashboard_config.host,
                "remote_access_allowed": False,
                "local_mutations_enabled": self.dashboard_config.allow_unauthenticated_local_actions,
                "active_authenticated_sessions": authenticated_sessions,
                "production_mode": self.dashboard_config.production_mode,
            },
            "log_retention_days": self.dashboard_config.log_retention_days,
            "layers": layers,
        }
