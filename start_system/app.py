"""
Unified 1-Command Launcher for the Complete 6-Layer Hybrid Suricata + ML-NIDPS System.

Usage:
    # Start all 6 layers (Suricata Live Capture + Ingestion + ML + Fusion + XAI + SIEM Dashboard):
    .\\.venv\\Scripts\\python.exe start_system\\app.py

    # Start Layers 2-6 + SIEM Dashboard without live Suricata (e.g., non-Admin or simulation mode):
    .\\.venv\\Scripts\\python.exe start_system\\app.py --no-suricata

    # Preflight check of all 6 layers:
    .\\.venv\\Scripts\\python.exe start_system\\app.py --check
"""
from __future__ import annotations

import argparse
import atexit
import json
import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PIPELINE_DIR = _REPO_ROOT / "nidps_pipeline"
for _p in (str(_REPO_ROOT), str(_PIPELINE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ingestion import IngestionConfig
from soc_dashboard import DashboardConfig, PipelineOrchestrator, create_app


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified 6-Layer Hybrid Suricata + ML-NIDPS Enterprise SIEM Launcher"
    )
    parser.add_argument("--check", action="store_true", help="Verify all 6 layers and exit")
    parser.add_argument("--no-suricata", action="store_true", help="Skip starting live Suricata process")
    parser.add_argument("--interface", default="auto", help="Capture adapter name, IP, NPF device, or 'auto'")
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind host; remote access requires configured authentication",
    )
    parser.add_argument("--port", type=int, default=8000, help="Dashboard bind port (default 8000)")
    default_backend = os.environ.get(
        "NIDPS_STREAM_BACKEND",
        "redis" if os.environ.get("NIDPS_ENVIRONMENT", "").strip().lower() == "production" else "auto",
    )
    parser.add_argument(
        "--backend",
        choices=["auto", "redis", "memory"],
        default=default_backend,
    )
    args = parser.parse_args()

    dash_cfg = DashboardConfig(host=args.host, port=args.port)
    if dash_cfg.production_mode and args.backend != "redis":
        raise ValueError("Production mode requires the Redis stream backend.")
    ing_cfg = IngestionConfig(backend=args.backend)
    orchestrator = PipelineOrchestrator(dashboard_config=dash_cfg, ingestion_config=ing_cfg)

    def _cleanup() -> None:
        try:
            orchestrator.stop_live_suricata()
        except Exception:
            pass
        try:
            orchestrator.broker.close()
        except Exception:
            pass
        try:
            orchestrator.store.close()
        except Exception:
            pass

    atexit.register(_cleanup)

    if args.check:
        health = orchestrator.system_health()
        print(json.dumps(health, indent=2))
        _cleanup()
        return 0

    suricata_msg = "Skipped (--no-suricata)"
    if not args.no_suricata:
        try:
            res = orchestrator.start_live_suricata(interface=args.interface)
            suricata_msg = (
                f"LIVE (PID={res.get('pid')}, device={res.get('device')})"
                if res.get("running")
                else f"STANDBY ({res.get('message')})"
            )
        except Exception as exc:
            suricata_msg = f"STANDBY ({exc})"

    print("\n" + "=" * 68)
    print("  Defense Guard — Hybrid Suricata + ML-NIDPS initialized")
    print("=" * 68)
    print(f"  Layer 1 (Suricata)   : {suricata_msg}")
    print(f"  Layer 2 (Ingestion)  : {orchestrator.broker.backend_name.upper()} Streams + Live eve.json Tailer")
    print("  Layer 3 (ML Engine)  : LightGBM Binary + 4-Class + IsoForest + 60s Window")
    print("  Layer 4 (Fusion)     : Conflict-Free 6-Rule Decision Fusion + 10s Dedup")
    print("  Layer 5 (Async XAI)  : Role-Aware TreeSHAP (Tier-1 / Tier-2 / Tier-3)")
    print(f"  Layer 6 (Defense Guard UI) : http://127.0.0.1:{args.port}")
    print("  Remote access        : Disabled until server-side authentication is configured")
    print("=" * 68 + "\n")

    import uvicorn

    app = create_app(orchestrator=orchestrator, enable_live_tail=True)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
