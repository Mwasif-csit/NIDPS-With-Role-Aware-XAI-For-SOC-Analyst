"""Operator preflight checks and model-validation report template generator."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

from ingestion import IngestionConfig
from predictor import ATTACK_ML_CLASS_NAMES

from .config import DashboardConfig

MODEL_ARTIFACT_FILENAMES = (
    "lgbm_binary_operational.joblib",
    "lgbm_multiclass_operational.joblib",
    "isoforest_benign_only.joblib",
    "isoforest_scaler.joblib",
    "pipeline_thresholds.json",
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_model_artifact_hashes(models_dir: Path) -> Dict[str, str]:
    """Return SHA-256 hex digests for every required model artifact in models_dir."""
    resolved = Path(models_dir)
    return {
        filename: _sha256_file(resolved / filename)
        for filename in MODEL_ARTIFACT_FILENAMES
        if (resolved / filename).is_file()
    }


def build_model_validation_template(models_dir: Path, release_id: str) -> Dict[str, Any]:
    """Build an unapproved schema-v1 model-validation report template with real hashes."""
    resolved = Path(models_dir)
    hashes = compute_model_artifact_hashes(resolved)
    missing = [name for name in MODEL_ARTIFACT_FILENAMES if name not in hashes]
    if missing:
        raise FileNotFoundError(
            f"Missing model artifacts in {resolved}: {', '.join(missing)}"
        )
    return {
        "schema_version": 1,
        "release_id": release_id.strip() or "release-candidate-1",
        "evaluated_at": "",
        "model_artifacts": hashes,
        "dataset": {
            "dataset_id": "",
            "independent_test_set": False,
        },
        "metrics": {
            "binary": {
                "false_positive_rate": None,
            },
            "multiclass": {
                "macro_f1": None,
                "per_class_recall": {name: None for name in ATTACK_ML_CLASS_NAMES},
            },
            "calibration": {
                "expected_calibration_error": None,
            },
        },
        "approval": {
            "status": "pending_review",
            "reviewer": "",
            "approved_at": "",
        },
    }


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


def _load_dashboard_config_from_env() -> DashboardConfig:
    env = os.environ
    default_db = Path(__file__).resolve().parent / "data" / "siem.db"
    return DashboardConfig(
        environment=env.get("NIDPS_ENVIRONMENT", "development").strip().lower(),
        host=env.get("NIDPS_DASHBOARD_HOST", "127.0.0.1"),
        port=int(env.get("NIDPS_DASHBOARD_PORT", "8000")),
        public_base_url=env.get("NIDPS_PUBLIC_BASE_URL", "").strip().rstrip("/"),
        entra_tenant_id=env.get("NIDPS_ENTRA_TENANT_ID", "").strip(),
        entra_client_id=env.get("NIDPS_ENTRA_CLIENT_ID", "").strip(),
        entra_client_secret=env.get("NIDPS_ENTRA_CLIENT_SECRET", ""),
        ingest_token=env.get("NIDPS_INGEST_TOKEN", ""),
        session_ttl_seconds=int(env.get("NIDPS_SESSION_TTL_SECONDS", "28800")),
        allow_unauthenticated_local_actions=(
            env.get("NIDPS_ALLOW_UNAUTHENTICATED_LOCAL_ACTIONS", "").strip().lower()
            in {"1", "true", "yes"}
        ),
        log_retention_days=int(env.get("NIDPS_LOG_RETENTION_DAYS", "30")),
        backup_retention_days=int(env.get("NIDPS_BACKUP_RETENTION_DAYS", "30")),
        db_path=Path(env.get("NIDPS_DB_PATH", str(default_db))),
        backup_dir=(
            Path(env["NIDPS_BACKUP_DIR"]) if env.get("NIDPS_BACKUP_DIR") else None
        ),
        model_validation_report=(
            Path(env["NIDPS_MODEL_VALIDATION_REPORT"])
            if env.get("NIDPS_MODEL_VALIDATION_REPORT")
            else None
        ),
        last_restore_test_at=env.get("NIDPS_LAST_RESTORE_TEST_AT", "").strip(),
        single_node_risk_accepted=(
            env.get("NIDPS_SINGLE_NODE_RISK_ACCEPTED", "").strip().lower()
            in {"1", "true", "yes"}
        ),
    )


def _load_ingestion_config_from_env() -> IngestionConfig:
    env = os.environ
    default_backend = (
        "redis"
        if env.get("NIDPS_ENVIRONMENT", "").strip().lower() == "production"
        else "auto"
    )
    return IngestionConfig(
        redis_url=env.get("NIDPS_REDIS_URL", "redis://127.0.0.1:6379/0"),
        backend=env.get("NIDPS_STREAM_BACKEND", default_backend),
    )


def _check_model_validation(
    report_path: Optional[Path],
    models_dir: Path,
) -> Dict[str, str]:
    artifact_hashes = compute_model_artifact_hashes(models_dir)
    missing_artifacts = [
        name for name in MODEL_ARTIFACT_FILENAMES if name not in artifact_hashes
    ]
    if missing_artifacts:
        return {
            "name": "Model validation and calibration",
            "status": "BLOCKED",
            "evidence": f"Missing model artifacts: {', '.join(missing_artifacts)}.",
        }
    if report_path is None:
        return {
            "name": "Model validation and calibration",
            "status": "BLOCKED",
            "evidence": "NIDPS_MODEL_VALIDATION_REPORT is not configured.",
        }
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {
            "name": "Model validation and calibration",
            "status": "BLOCKED",
            "evidence": f"Validation report cannot be read ({type(exc).__name__}).",
        }

    reason = ""
    if not isinstance(report, dict):
        reason = "Report must be a JSON object."
    elif report.get("schema_version") != 1:
        reason = "Report schema_version must be 1."
    elif not isinstance(report.get("release_id"), str) or not report["release_id"].strip():
        reason = "Report release_id is missing."
    elif report.get("model_artifacts") != artifact_hashes:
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
                or any(
                    not math.isfinite(float(value)) or not 0 <= float(value) <= 1
                    for value in values
                )
                or any(
                    not isinstance(value, (int, float))
                    or not math.isfinite(float(value))
                    or not 0 <= float(value) <= 1
                    for value in class_recall.values()
                )
            ):
                reason = (
                    "False-positive, per-class recall, macro-F1, and calibration "
                    "metrics must be in [0, 1]."
                )
            else:
                evaluated_at = _parse_utc_timestamp(report.get("evaluated_at"))
                approved_at = _parse_utc_timestamp(approval.get("approved_at"))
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
                            f"Approved release {report['release_id']} matches the model "
                            "artifact SHA-256 hashes."
                        ),
                    }

    return {
        "name": "Model validation and calibration",
        "status": "BLOCKED",
        "evidence": reason,
    }


def _check_backup_dir(backup_dir: Optional[Path]) -> Dict[str, str]:
    if backup_dir is None:
        return {
            "name": "Database backup",
            "status": "BLOCKED",
            "evidence": "NIDPS_BACKUP_DIR is not configured.",
        }
    try:
        backups = [
            path
            for path in backup_dir.glob("siem-*.sqlite3")
            if path.is_file() and path.stat().st_size > 0
        ]
        newest = max(backups, key=lambda path: path.stat().st_mtime, default=None)
        if newest is None:
            return {
                "name": "Database backup",
                "status": "BLOCKED",
                "evidence": "No non-empty scheduled SQLite backup was found.",
            }
        age_seconds = time.time() - newest.stat().st_mtime
        if age_seconds < -300:
            return {
                "name": "Database backup",
                "status": "BLOCKED",
                "evidence": "Newest backup timestamp is more than five minutes in the future.",
            }
        if age_seconds > 26 * 60 * 60:
            return {
                "name": "Database backup",
                "status": "BLOCKED",
                "evidence": "Newest backup is older than the 26-hour freshness limit.",
            }
        conn = sqlite3.connect(f"{newest.resolve().as_uri()}?mode=ro", uri=True)
        try:
            row = conn.execute("PRAGMA quick_check").fetchone()
            integrity = str(row[0]) if row else "unknown"
        finally:
            conn.close()
        if integrity.lower() != "ok":
            return {
                "name": "Database backup",
                "status": "BLOCKED",
                "evidence": f"Newest backup failed SQLite quick_check: {integrity}.",
            }
        return {
            "name": "Database backup",
            "status": "PASS",
            "evidence": f"Verified backup {newest.name} is {age_seconds / 3600:.1f} hours old.",
        }
    except (OSError, sqlite3.DatabaseError) as exc:
        return {
            "name": "Database backup",
            "status": "BLOCKED",
            "evidence": f"Backup check failed ({type(exc).__name__}).",
        }


def _check_restore_test(last_restore_test_at: str) -> Dict[str, str]:
    tested_at = _parse_utc_timestamp(last_restore_test_at)
    now = time.time()
    if tested_at is None:
        return {
            "name": "Disaster recovery restore test",
            "status": "BLOCKED",
            "evidence": "NIDPS_LAST_RESTORE_TEST_AT is missing or not ISO-8601 UTC.",
        }
    if tested_at > now:
        return {
            "name": "Disaster recovery restore test",
            "status": "BLOCKED",
            "evidence": "The recorded restore test timestamp is in the future.",
        }
    if now - tested_at > 180 * 24 * 60 * 60:
        return {
            "name": "Disaster recovery restore test",
            "status": "BLOCKED",
            "evidence": "The recorded restore test is older than 180 days.",
        }
    return {
        "name": "Disaster recovery restore test",
        "status": "PASS",
        "evidence": f"Full restore test recorded at {last_restore_test_at}.",
    }


def run_preflight(models_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Run all configuration and artifact preflight checks without bypassing any gate."""
    resolved_models_dir = Path(models_dir) if models_dir is not None else (_PIPELINE_DIR / "models")
    checks: List[Dict[str, str]] = []

    cfg: Optional[DashboardConfig] = None
    try:
        cfg = _load_dashboard_config_from_env()
        if not cfg.production_mode:
            checks.append(
                {
                    "name": "Dashboard production configuration",
                    "status": "BLOCKED",
                    "evidence": "NIDPS_ENVIRONMENT must be set to 'production'.",
                }
            )
        else:
            checks.append(
                {
                    "name": "Dashboard production configuration",
                    "status": "PASS",
                    "evidence": "Production Entra OIDC, HTTPS origin, token, and external DB path validated.",
                }
            )
    except ValueError as exc:
        checks.append(
            {
                "name": "Dashboard production configuration",
                "status": "BLOCKED",
                "evidence": str(exc),
            }
        )

    try:
        ing_cfg = _load_ingestion_config_from_env()
        if ing_cfg.backend != "redis":
            checks.append(
                {
                    "name": "Redis stream security",
                    "status": "BLOCKED",
                    "evidence": "NIDPS_STREAM_BACKEND must be 'redis' in production.",
                }
            )
        else:
            ing_cfg.validate_production_security()
            checks.append(
                {
                    "name": "Redis stream security",
                    "status": "PASS",
                    "evidence": "Redis backend and named ACL credential configuration validated.",
                }
            )
    except ValueError as exc:
        checks.append(
            {
                "name": "Redis stream security",
                "status": "BLOCKED",
                "evidence": str(exc),
            }
        )

    report_env = os.environ.get("NIDPS_MODEL_VALIDATION_REPORT", "").strip()
    report_path = cfg.model_validation_report if cfg is not None else (Path(report_env) if report_env else None)
    checks.append(_check_model_validation(report_path, resolved_models_dir))

    backup_env = os.environ.get("NIDPS_BACKUP_DIR", "").strip()
    backup_dir = cfg.backup_dir if cfg is not None else (Path(backup_env) if backup_env else None)
    checks.append(_check_backup_dir(backup_dir))

    restore_ts = (
        cfg.last_restore_test_at
        if cfg is not None
        else os.environ.get("NIDPS_LAST_RESTORE_TEST_AT", "").strip()
    )
    checks.append(_check_restore_test(restore_ts))

    risk_accepted = (
        cfg.single_node_risk_accepted
        if cfg is not None
        else os.environ.get("NIDPS_SINGLE_NODE_RISK_ACCEPTED", "").strip().lower() in {"1", "true", "yes"}
    )
    checks.append(
        {
            "name": "Single-node availability risk",
            "status": "PASS" if risk_accepted else "BLOCKED",
            "evidence": (
                "Single-node outage risk acceptance is recorded."
                if risk_accepted
                else "NIDPS_SINGLE_NODE_RISK_ACCEPTED must be set to true after documented acceptance."
            ),
        }
    )

    return {
        "ready": all(check["status"] == "PASS" for check in checks),
        "checks": checks,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Defense Guard production preflight checks or generate a model validation template."
    )
    parser.add_argument(
        "--write-model-report-template",
        type=Path,
        default=None,
        help="Write an unapproved schema-v1 model validation template JSON to this path.",
    )
    parser.add_argument(
        "--release-id",
        default="release-candidate-1",
        help="Release identifier used when generating a model validation template.",
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=None,
        help="Optional override for the model artifacts directory.",
    )
    args = parser.parse_args(argv)

    models_dir = args.models_dir or (_PIPELINE_DIR / "models")
    if args.write_model_report_template is not None:
        template = build_model_validation_template(models_dir, args.release_id)
        out_path = Path(args.write_model_report_template)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
        print(str(out_path))
        return 0

    result = run_preflight(models_dir=models_dir)
    print(json.dumps(result, indent=2))
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
