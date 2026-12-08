"""Verify SQLite SIEM backups by restoring to an isolated temporary directory."""
from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .config import DashboardConfig
from .store import SIEMStore

_VERIFY_TABLES = (
    "decisions",
    "xai_bundles",
    "enforced_rules",
    "analyst_feedback",
    "event_logs",
    "auth_sessions",
)


def _select_backup_file(
    backup_dir: Optional[Path] = None,
    backup_path: Optional[Path] = None,
) -> Path:
    if backup_path is not None:
        target = Path(backup_path)
        if not target.is_file() or target.stat().st_size == 0:
            raise FileNotFoundError(f"Backup file is missing or empty: {target}")
        return target

    resolved_dir = Path(backup_dir) if backup_dir is not None else DashboardConfig().backup_dir
    if resolved_dir is None or not resolved_dir.is_dir():
        raise FileNotFoundError("Backup directory is not configured or does not exist.")

    candidates = [
        path
        for path in resolved_dir.glob("siem-*.sqlite3")
        if path.is_file() and path.stat().st_size > 0
    ]
    newest = max(candidates, key=lambda path: path.stat().st_mtime, default=None)
    if newest is None:
        raise FileNotFoundError(f"No non-empty siem-*.sqlite3 backup found in {resolved_dir}.")
    return newest


def verify_latest_backup_restore(
    backup_dir: Optional[Path] = None,
    backup_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Copy a backup into an isolated temp dir, verify SQLite integrity, and count table rows."""
    target = _select_backup_file(backup_dir=backup_dir, backup_path=backup_path)

    with tempfile.TemporaryDirectory(prefix="nidps_restore_verify_") as tmpdir:
        restored_path = Path(tmpdir) / target.name
        shutil.copy2(target, restored_path)

        conn = sqlite3.connect(str(restored_path))
        try:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            integrity = str(row[0]) if row else "unknown"
        finally:
            conn.close()

        if integrity.lower() != "ok":
            raise RuntimeError(f"Restored backup failed PRAGMA integrity_check: {integrity}")

        store = SIEMStore(restored_path)
        try:
            counts: Dict[str, int] = {}
            with store._lock:
                for table in _VERIFY_TABLES:
                    count_row = store._conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
                    counts[table] = int(count_row[0]) if count_row else 0
        finally:
            store.close()

    return {
        "backup_file": str(target.resolve()),
        "integrity_check": "ok",
        "verified_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "table_counts": counts,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a Defense Guard SQLite backup by restoring it to a temporary directory."
    )
    parser.add_argument(
        "--backup-dir",
        type=Path,
        default=None,
        help="Directory containing siem-*.sqlite3 backups (defaults to NIDPS_BACKUP_DIR).",
    )
    parser.add_argument(
        "--backup-file",
        type=Path,
        default=None,
        help="Explicit backup file to restore and verify.",
    )
    args = parser.parse_args(argv)

    try:
        result = verify_latest_backup_restore(
            backup_dir=args.backup_dir,
            backup_path=args.backup_file,
        )
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "FAIL",
                    "error_type": type(exc).__name__,
                    "detail": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
