import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[2]
_PIPELINE_DIR = _REPO_ROOT / "nidps_pipeline"
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from predictor import ATTACK_ML_CLASS_NAMES
from soc_dashboard.config import DashboardConfig
from soc_dashboard.enforcer import SafeIPSEnforcer
from soc_dashboard.preflight import (
    MODEL_ARTIFACT_FILENAMES,
    build_model_validation_template,
    compute_model_artifact_hashes,
    run_preflight,
)
from soc_dashboard.restore_verify import verify_latest_backup_restore
from soc_dashboard.store import SIEMStore
from suricata_layer import SuricataConfig, SuricataEngine


class TestProductionOps(unittest.TestCase):
    def test_verify_latest_backup_restore_valid_missing_and_corrupt(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            db_path = tmp_path / "siem.db"
            backup_dir = tmp_path / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup_file = backup_dir / "siem-20261208T000000Z.sqlite3"

            store = SIEMStore(db_path)
            try:
                store.save_system_log("INFO", "test", "backup_seed", "Seed row for backup test.")
                store.create_backup(backup_file)
            finally:
                store.close()

            result = verify_latest_backup_restore(backup_dir=backup_dir)
            self.assertEqual(result["integrity_check"], "ok")
            self.assertEqual(Path(result["backup_file"]), backup_file.resolve())
            parsed_ts = datetime.fromisoformat(result["verified_at"].replace("Z", "+00:00"))
            self.assertIsNotNone(parsed_ts.tzinfo)
            self.assertEqual(
                set(result["table_counts"]),
                {
                    "decisions",
                    "xai_bundles",
                    "enforced_rules",
                    "analyst_feedback",
                    "event_logs",
                    "auth_sessions",
                },
            )
            self.assertGreaterEqual(result["table_counts"]["event_logs"], 1)

            with self.assertRaises(FileNotFoundError):
                verify_latest_backup_restore(backup_dir=tmp_path / "does_not_exist")

            corrupt_dir = tmp_path / "corrupt_backups"
            corrupt_dir.mkdir(parents=True, exist_ok=True)
            corrupt_file = corrupt_dir / "siem-20261208T010000Z.sqlite3"
            corrupt_file.write_bytes(b"not a valid sqlite database payload")
            with self.assertRaises((RuntimeError, sqlite3.DatabaseError)):
                verify_latest_backup_restore(backup_dir=corrupt_dir)

    def test_build_model_validation_template_uses_real_hashes_and_pending_status(self):
        models_dir = _PIPELINE_DIR / "models"
        template = build_model_validation_template(models_dir, "release-test-1")
        self.assertEqual(template["schema_version"], 1)
        self.assertEqual(template["release_id"], "release-test-1")
        self.assertEqual(template["approval"]["status"], "pending_review")
        self.assertFalse(template["dataset"]["independent_test_set"])

        artifacts = template["model_artifacts"]
        self.assertEqual(set(artifacts), set(MODEL_ARTIFACT_FILENAMES))
        for digest in artifacts.values():
            self.assertEqual(len(digest), 64)
            self.assertTrue(all(ch in "0123456789abcdef" for ch in digest))

    def test_run_preflight_blocks_dev_env_and_passes_valid_production_env(self):
        models_dir = _PIPELINE_DIR / "models"
        with patch.dict(os.environ, {"NIDPS_ENVIRONMENT": "development"}, clear=True):
            dev_result = run_preflight(models_dir=models_dir)
        self.assertFalse(dev_result["ready"])
        self.assertTrue(any(check["status"] == "BLOCKED" for check in dev_result["checks"]))

        with tempfile.TemporaryDirectory() as tmpdir:
            ext_root = Path(tmpdir)
            db_path = ext_root / "data" / "siem.db"
            backup_dir = ext_root / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup_file = backup_dir / "siem-20261208T020000Z.sqlite3"

            store = SIEMStore(db_path)
            try:
                store.create_backup(backup_file)
            finally:
                store.close()

            now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            report_path = ext_root / "model_validation_report.json"
            report_payload = {
                "schema_version": 1,
                "release_id": "prod-release-2026-12",
                "evaluated_at": now_iso,
                "model_artifacts": compute_model_artifact_hashes(models_dir),
                "dataset": {
                    "dataset_id": "apex-ids-holdout-2026",
                    "independent_test_set": True,
                },
                "metrics": {
                    "binary": {"false_positive_rate": 0.01},
                    "multiclass": {
                        "macro_f1": 0.92,
                        "per_class_recall": {name: 0.9 for name in ATTACK_ML_CLASS_NAMES},
                    },
                    "calibration": {"expected_calibration_error": 0.03},
                },
                "approval": {
                    "status": "approved",
                    "reviewer": "soc-lead@example.internal",
                    "approved_at": now_iso,
                },
            }
            report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")

            prod_env = {
                "NIDPS_ENVIRONMENT": "production",
                "NIDPS_DASHBOARD_HOST": "127.0.0.1",
                "NIDPS_DASHBOARD_PORT": "8000",
                "NIDPS_PUBLIC_BASE_URL": "https://soc.example.internal",
                "NIDPS_ENTRA_TENANT_ID": "123e4567-e89b-12d3-a456-426614174000",
                "NIDPS_ENTRA_CLIENT_ID": "test-client-id",
                "NIDPS_ENTRA_CLIENT_SECRET": "test-client-secret-value",
                "NIDPS_INGEST_TOKEN": "a" * 32,
                "NIDPS_STREAM_BACKEND": "redis",
                "NIDPS_REDIS_URL": "rediss://nidps_worker:test-secret@127.0.0.1:6379/0",
                "NIDPS_DB_PATH": str(db_path),
                "NIDPS_BACKUP_DIR": str(backup_dir),
                "NIDPS_MODEL_VALIDATION_REPORT": str(report_path),
                "NIDPS_LAST_RESTORE_TEST_AT": now_iso,
                "NIDPS_SINGLE_NODE_RISK_ACCEPTED": "true",
            }
            with patch.dict(os.environ, prod_env, clear=True):
                prod_result = run_preflight(models_dir=models_dir)

            self.assertTrue(prod_result["ready"], msg=json.dumps(prod_result, indent=2))
            self.assertTrue(all(check["status"] == "PASS" for check in prod_result["checks"]))

    def test_enforcer_handles_missing_dst_port_and_sanitizes_attack_class(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            rules_path = tmp_path / "ml_dynamic.rules"
            cfg = DashboardConfig(db_path=tmp_path / "siem.db", validate_suricata_on_approve=False)
            store = SIEMStore(cfg.db_path)
            suricata_engine = SuricataEngine(SuricataConfig(dynamic_rules_path=rules_path))
            enforcer = SafeIPSEnforcer(config=cfg, store=store, suricata_engine=suricata_engine)
            try:
                rule_none = enforcer.approve_and_enforce(
                    decision={
                        "decision_id": "dec-port-none",
                        "src_ip": "198.51.100.42",
                        "dst_port": None,
                        "proto": "TCP",
                        "final_verdict": "ML_EVASION_ATTACK",
                        "canonical_attack_class": 'web-attack"; drop ip',
                    },
                    approved_by_role="tier2",
                )
                self.assertIn("-> $HOME_NET any ", rule_none["rule_text"])
                self.assertNotIn('";', rule_none["rule_text"].split('(msg:"', 1)[1].split('"', 1)[0])

                rule_any = enforcer.approve_and_enforce(
                    decision={
                        "decision_id": "dec-port-any",
                        "src_ip": "198.51.100.43",
                        "dst_port": "any",
                        "proto": "UDP",
                        "final_verdict": "ZERO_DAY_SUSPECT",
                        "canonical_attack_class": "reconnaissance",
                    },
                    approved_by_role="tier2",
                )
                self.assertTrue(rule_any["rule_text"].startswith("alert udp 198.51.100.43 any -> $HOME_NET any "))
            finally:
                store.close()
