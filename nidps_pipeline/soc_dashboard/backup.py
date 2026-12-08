"""Create and prune verified SQLite backups for scheduled Windows tasks."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .config import DashboardConfig
from .store import SIEMStore

_BACKUP_NAME = re.compile(r"^siem-\d{8}T\d{6}Z\.sqlite3$")


def create_scheduled_backup(config: Optional[DashboardConfig] = None) -> Path:
    cfg = config or DashboardConfig()
    if cfg.backup_dir is None:
        raise RuntimeError("NIDPS_BACKUP_DIR must be configured before creating backups.")
    if not cfg.db_path.is_file() or cfg.db_path.stat().st_size == 0:
        raise FileNotFoundError("The live SIEM database is missing or empty.")

    cfg.backup_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = cfg.backup_dir / f"siem-{timestamp}.sqlite3"
    store = SIEMStore(cfg.db_path, log_retention_days=cfg.log_retention_days)
    try:
        store.create_backup(destination)
    finally:
        store.close()

    cutoff = time.time() - cfg.backup_retention_days * 24 * 60 * 60
    for candidate in cfg.backup_dir.iterdir():
        if (
            _BACKUP_NAME.fullmatch(candidate.name)
            and candidate.is_file()
            and candidate.stat().st_mtime < cutoff
        ):
            candidate.unlink()
    return destination


if __name__ == "__main__":
    print(create_scheduled_backup())
