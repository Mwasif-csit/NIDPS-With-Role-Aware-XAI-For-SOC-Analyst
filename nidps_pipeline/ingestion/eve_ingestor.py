"""
Layer 2: Suricata `eve.json` Ingestor -> StreamBroker + FlowAlertCache.

Connects Layer 1 (`suricata_layer.py`) to Layer 2 (`RedisStreamBroker` / `MemoryStreamBroker`).
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from suricata_layer import (
    eve_flow_to_ml_dict,
    extract_suricata_alert,
    parse_eve_line,
)

from .alert_cache import FlowAlertCache
from .config import IngestionConfig
from .stream_broker import StreamBroker, create_broker


class EveIngestor:
    """Reads Suricata `eve.json` lines, caches alerts by `flow_id`, and publishes flows to Streams."""

    def __init__(
        self,
        config: Optional[IngestionConfig] = None,
        broker: Optional[StreamBroker] = None,
        alert_cache: Optional[FlowAlertCache] = None,
    ) -> None:
        self.config = config or IngestionConfig()
        self.broker = broker or create_broker(self.config)
        self.alert_cache = alert_cache or FlowAlertCache(
            ttl_s=self.config.alert_cache_ttl_s,
            maxsize=self.config.alert_cache_maxsize,
        )
        self._lock = threading.Lock()
        self._lines_read = 0
        self._flows_published = 0
        self._alerts_cached = 0
        self._ignored_events = 0
        self._errors = 0

    def ingest_line(self, raw_line: str) -> Optional[str]:
        """Parse and route one `eve.json` line. Returns `'flow'`, `'alert'`, `'drop'`, or `None`."""
        with self._lock:
            self._lines_read += 1

        event = parse_eve_line(raw_line)
        if event is None:
            with self._lock:
                self._ignored_events += 1
            return None

        ev_type = event.get("event_type")
        try:
            if ev_type in ("alert", "drop"):
                norm_alert = extract_suricata_alert(event)
                self.alert_cache.put(norm_alert)
                self.broker.publish(self.config.alert_stream, norm_alert)
                with self._lock:
                    self._alerts_cached += 1
                return str(ev_type)

            if ev_type == "flow":
                ml_dict = eve_flow_to_ml_dict(event)
                self.broker.publish(self.config.flow_stream, ml_dict)
                with self._lock:
                    self._flows_published += 1
                return "flow"
        except Exception:
            with self._lock:
                self._errors += 1
            return None
        return None

    def ingest_file_once(self, eve_path: Optional[Path] = None) -> Dict[str, Any]:
        """Read an entire `eve.json` file once (useful for PCAP replay & testing)."""
        target = Path(eve_path or self.config.eve_path)
        if not target.is_file():
            raise FileNotFoundError(f"eve.json file not found: {target}")

        with target.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                self.ingest_line(line)
        return self.metrics()

    def tail_forever(
        self,
        stop_event: Optional[threading.Event] = None,
        start_at_end: bool = True,
    ) -> None:
        """
        Continuously tail `config.eve_path`, handling file creation, truncation, and rotation.
        """
        target = self.config.eve_path
        stop = stop_event or threading.Event()
        offset = 0
        last_inode: Optional[int] = None

        if start_at_end and target.is_file():
            st = target.stat()
            offset = st.st_size
            last_inode = getattr(st, "st_ino", None)

        while not stop.is_set():
            if not target.is_file():
                stop.wait(self.config.poll_interval_s)
                continue

            st = target.stat()
            cur_inode = getattr(st, "st_ino", None)
            if last_inode is not None and cur_inode != last_inode:
                offset = 0
            elif st.st_size < offset:
                offset = 0
            last_inode = cur_inode

            if st.st_size > offset:
                with target.open("r", encoding="utf-8", errors="ignore") as fh:
                    fh.seek(offset)
                    while not stop.is_set():
                        line = fh.readline()
                        if not line:
                            break
                        if not line.endswith("\n"):
                            break
                        offset = fh.tell()
                        self.ingest_line(line)
            else:
                stop.wait(self.config.poll_interval_s)

    def metrics(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "lines_read": self._lines_read,
                "flows_published": self._flows_published,
                "alerts_cached": self._alerts_cached,
                "ignored_events": self._ignored_events,
                "errors": self._errors,
                "backend": self.broker.backend_name,
                "broker_health": self.broker.health(),
                "alert_cache": self.alert_cache.stats(),
            }


def _cli_main() -> int:
    parser = argparse.ArgumentParser(description="Layer 2 EVE Ingestor & Redis Streams Buffer CLI")
    parser.add_argument("--check", action="store_true", help="Check Layer 1 eve.json & Layer 2 broker health")
    parser.add_argument("--replay", type=str, default=None, help="Ingest an existing eve.json file once")
    parser.add_argument("--run", action="store_true", help="Tail live eve.json into Layer 2 streams")
    parser.add_argument("--backend", choices=["auto", "redis", "memory"], default=None)
    args = parser.parse_args()

    cfg = IngestionConfig(backend=args.backend) if args.backend else IngestionConfig()
    ingestor = EveIngestor(config=cfg)

    try:
        if args.check:
            payload = {
                "eve_path": str(cfg.eve_path),
                "eve_exists": cfg.eve_path.is_file(),
                "config_backend": cfg.backend,
                "active_backend": ingestor.broker.backend_name,
                "broker_health": ingestor.broker.health(),
                "alert_cache": ingestor.alert_cache.stats(),
            }
            print(json.dumps(payload, indent=2))
            return 0

        if args.replay:
            summary = ingestor.ingest_file_once(Path(args.replay))
            print(json.dumps(summary, indent=2))
            return 0

        if args.run:
            stop_ev = threading.Event()
            print(f"Layer 2 EveIngestor running (backend={ingestor.broker.backend_name}, eve={cfg.eve_path})")
            try:
                ingestor.tail_forever(stop_event=stop_ev, start_at_end=False)
            except KeyboardInterrupt:
                stop_ev.set()
            print(json.dumps(ingestor.metrics(), indent=2))
            return 0

        parser.print_help()
        return 0
    finally:
        ingestor.broker.close()


if __name__ == "__main__":
    sys.exit(_cli_main())
