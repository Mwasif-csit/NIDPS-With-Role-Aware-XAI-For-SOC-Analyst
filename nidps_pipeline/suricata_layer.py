"""
Layer 1: Suricata Engine Integration & EVE-to-ML Flow Adapter.

Provides:
  - Capability & binary discovery (`detect_capabilities`, `SuricataConfig`)
  - Subprocess lifecycle, PCAP replay, and config validation (`SuricataEngine`)
  - Safe dynamic rule writer with SID range enforcement & rollback (`add_dynamic_rule`)
  - Ultra-fast `eve.json` line parser & Flow Adapter (`parse_eve_line`, `eve_flow_to_ml_dict`, `extract_suricata_alert`)
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_PIPELINE_DIR = str(Path(__file__).resolve().parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from config import (
    ENCRYPTED_PORTS,
    SURICATA_CONFIG_PATH,
    SURICATA_DYNAMIC_RULES_PATH,
    SURICATA_EVE_PATH,
    SURICATA_LOG_DIR,
    SURICATA_ML_SID_MAX,
    SURICATA_ML_SID_MIN,
)

_ALLOWED_EVE_TYPES = frozenset({"flow", "alert", "drop"})
_SID_PATTERN = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
_RULE_HEADER_PATTERN = re.compile(r"^\s*(alert|drop)\s+(tcp|udp|icmp|ip)\s+", re.IGNORECASE)


def find_suricata_binary() -> Optional[Path]:
    """Locate the Suricata executable from SURICATA_BIN, standard Windows path, or PATH."""
    env_bin = os.environ.get("SURICATA_BIN")
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return candidate

    win_default = Path(r"C:\Program Files\Suricata\suricata.exe")
    if win_default.is_file():
        return win_default

    which_bin = shutil.which("suricata")
    if which_bin:
        return Path(which_bin)
    return None


@dataclass(frozen=True)
class SuricataCapabilities:
    """Compiled runtime capabilities reported by the Suricata binary."""

    version: str
    npcap: bool
    windivert: bool
    nfqueue: bool
    af_packet: bool
    unix_socket: bool
    hiredis: bool


def detect_capabilities(binary_path: Path) -> SuricataCapabilities:
    """Inspect `suricata -V` and `suricata --build-info` for available capture/IPS modes."""
    ver_proc = subprocess.run(
        [str(binary_path), "-V"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    ver_text = (ver_proc.stdout or "") + "\n" + (ver_proc.stderr or "")
    ver_match = re.search(r"Suricata version\s+([^\s]+)", ver_text)
    version = ver_match.group(1) if ver_match else "unknown"

    info_proc = subprocess.run(
        [str(binary_path), "--build-info"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    info_text = (info_proc.stdout or "") + "\n" + (info_proc.stderr or "")

    def _has_feature(label: str) -> bool:
        m = re.search(rf"{re.escape(label)}\s*:\s*(yes|no)", info_text, re.IGNORECASE)
        return bool(m and m.group(1).lower() == "yes")

    return SuricataCapabilities(
        version=version,
        npcap=_has_feature("Npcap support"),
        windivert=_has_feature("WinDivert enabled"),
        nfqueue=_has_feature("NFQueue support"),
        af_packet=_has_feature("AF_PACKET support"),
        unix_socket=_has_feature("Unix socket enabled"),
        hiredis=_has_feature("hiredis support"),
    )


@dataclass
class SuricataConfig:
    """Configuration paths for Layer 1 Suricata integration."""

    binary_path: Optional[Path] = None
    config_path: Path = SURICATA_CONFIG_PATH
    dynamic_rules_path: Path = SURICATA_DYNAMIC_RULES_PATH
    log_dir: Path = SURICATA_LOG_DIR
    eve_path: Path = SURICATA_EVE_PATH

    def __post_init__(self) -> None:
        if self.binary_path is None:
            self.binary_path = find_suricata_binary()
        else:
            self.binary_path = Path(self.binary_path)
        self.config_path = Path(self.config_path)
        self.dynamic_rules_path = Path(self.dynamic_rules_path)
        self.log_dir = Path(self.log_dir)
        self.eve_path = Path(self.eve_path)


class SuricataEngine:
    """Manages Layer 1 Suricata validation, live/PCAP execution, and dynamic rules."""

    def __init__(self, config: Optional[SuricataConfig] = None) -> None:
        self.config = config or SuricataConfig()
        self._process: Optional[subprocess.Popen[str]] = None
        self._capabilities: Optional[SuricataCapabilities] = None

    def _require_binary(self) -> Path:
        if self.config.binary_path is None or not self.config.binary_path.is_file():
            raise FileNotFoundError(
                "Suricata binary not found. Install Suricata or set SURICATA_BIN."
            )
        return self.config.binary_path

    @property
    def capabilities(self) -> SuricataCapabilities:
        if self._capabilities is None:
            self._capabilities = detect_capabilities(self._require_binary())
        return self._capabilities

    def validate_config(self) -> Tuple[bool, str]:
        """Run `suricata -T` against the configured YAML and rules."""
        binary = self._require_binary()
        self.config.log_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            [
                str(binary),
                "-T",
                "-c",
                str(self.config.config_path),
                "-l",
                str(self.config.log_dir),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return proc.returncode == 0, output

    def list_interfaces(self) -> List[Dict[str, str]]:
        """
        List active capture interfaces.
        On Windows, queries active IPv4 adapters and maps GUIDs to `\\Device\\NPF_{GUID}`.
        On Linux/macOS, parses `suricata --list-adapters`.
        """
        if os.name == "nt":
            ps_script = (
                "$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' };"
                "$ips = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' };"
                "$rows = foreach ($a in $adapters) {"
                "  $ipObj = $ips | Where-Object { $_.InterfaceIndex -eq $a.ifIndex } | Select-Object -First 1;"
                "  if ($ipObj) {"
                "    [PSCustomObject]@{ name = $a.Name; description = $a.InterfaceDescription; guid = $a.InterfaceGuid; ipv4 = $ipObj.IPAddress }"
                "  }"
                "};"
                "$rows | ConvertTo-Json -Compress"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            raw = (proc.stdout or "").strip()
            if not raw:
                return []
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                return []
            items = [parsed] if isinstance(parsed, dict) else list(parsed)
            results: List[Dict[str, str]] = []
            for item in items:
                guid = str(item.get("guid", "")).strip()
                if not guid:
                    continue
                if not guid.startswith("{"):
                    guid = "{" + guid + "}"
                results.append({
                    "name": str(item.get("name", "")),
                    "description": str(item.get("description", "")),
                    "ipv4": str(item.get("ipv4", "")),
                    "guid": guid,
                    "npcap_device": f"\\Device\\NPF_{guid}",
                })
            return results

        binary = self._require_binary()
        proc = subprocess.run(
            [str(binary), "--list-adapters"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        interfaces: List[Dict[str, str]] = []
        for line in output.splitlines():
            m = re.search(r"Interface\s+'?([^\s']+)'?", line)
            if m:
                iface = m.group(1)
                interfaces.append({
                    "name": iface,
                    "description": iface,
                    "ipv4": "",
                    "guid": "",
                    "npcap_device": iface,
                })
        return interfaces

    def resolve_interface(self, interface: str = "auto") -> str:
        """
        Resolve `'auto'`, an adapter name (e.g. `'Wi-Fi'`), a description substring,
        an IPv4 address, or a raw `\\Device\\NPF_{...}` string into a capture device.
        """
        raw = (interface or "auto").strip()
        if raw.startswith("\\Device\\NPF_"):
            return raw
        try:
            ipaddress.ip_address(raw)
            return raw
        except ValueError:
            pass

        adapters = self.list_interfaces()
        if not adapters:
            if raw.lower() == "auto":
                raise RuntimeError("No active network adapters with IPv4 were found.")
            return raw

        if raw.lower() == "auto":
            virtual_tokens = ("vmware", "virtualbox", "hyper-v", "vethernet", "loopback")
            for ad in adapters:
                desc_low = (ad["name"] + " " + ad["description"]).lower()
                if not any(tok in desc_low for tok in virtual_tokens):
                    return ad["npcap_device"]
            return adapters[0]["npcap_device"]

        raw_low = raw.lower()
        for ad in adapters:
            if ad["name"].lower() == raw_low:
                return ad["npcap_device"]
        for ad in adapters:
            if raw_low in ad["description"].lower() or raw_low in ad["name"].lower():
                return ad["npcap_device"]
        raise ValueError(
            f"Interface {interface!r} not found. Active adapters: {[a['name'] for a in adapters]}"
        )

    def build_command(
        self,
        mode: str = "ids",
        interface: Optional[str] = None,
        pcap_path: Optional[Path] = None,
        nfqueue: int = 0,
    ) -> List[str]:
        """Build validated Suricata CLI arguments for IDS, inline IPS, or PCAP replay."""
        binary = self._require_binary()
        self.config.log_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(binary),
            "-c",
            str(self.config.config_path),
            "-l",
            str(self.config.log_dir),
        ]

        mode_norm = mode.lower().strip()
        if pcap_path is not None:
            cmd.extend(["-r", str(pcap_path)])
            return cmd

        if mode_norm == "ids":
            if not interface:
                raise ValueError("interface is required for live IDS mode.")
            resolved_iface = self.resolve_interface(interface)
            cmd.extend(["-i", resolved_iface])
        elif mode_norm == "nfqueue":
            if not self.capabilities.nfqueue:
                raise RuntimeError("This Suricata binary does not have NFQueue IPS support.")
            cmd.extend(["-q", str(nfqueue)])
        elif mode_norm == "af_packet":
            if not self.capabilities.af_packet:
                raise RuntimeError("This Suricata binary does not have AF_PACKET support.")
            if not interface:
                raise ValueError("interface is required for AF_PACKET mode.")
            cmd.extend(["--af-packet=" + interface])
        elif mode_norm == "windivert":
            if not self.capabilities.windivert:
                raise RuntimeError(
                    "This Suricata binary was built with WinDivert=no; inline Windows IPS is unavailable."
                )
            cmd.extend(["--windivert", "true"])
        else:
            raise ValueError(f"Unsupported Suricata mode: {mode!r}")

        return cmd

    def is_running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def start_live(self, interface: str, mode: str = "ids", nfqueue: int = 0) -> int:
        """Launch Suricata in the background for live capture and return its PID."""
        if self.is_running():
            raise RuntimeError("Suricata process is already running.")
        cmd = self.build_command(mode=mode, interface=interface, nfqueue=nfqueue)
        self._process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return self._process.pid

    def stop(self, timeout: int = 10) -> Optional[int]:
        """Gracefully terminate a running Suricata process."""
        if self._process is None:
            return None
        if self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=5)
        code = self._process.returncode
        self._process = None
        return code

    def run_pcap(self, pcap_path: Path) -> Tuple[int, str, Path]:
        """Replay an offline PCAP file through Suricata and return (returncode, output, eve_path)."""
        pcap = Path(pcap_path)
        if not pcap.is_file():
            raise FileNotFoundError(f"PCAP file not found: {pcap}")
        cmd = self.build_command(pcap_path=pcap)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
        output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return proc.returncode, output, self.config.eve_path

    def status(self) -> Dict[str, Any]:
        """Return current engine status, capabilities, and log file paths."""
        return {
            "running": self.is_running(),
            "pid": self._process.pid if self.is_running() and self._process else None,
            "binary_path": str(self.config.binary_path) if self.config.binary_path else None,
            "config_path": str(self.config.config_path),
            "eve_path": str(self.config.eve_path),
            "eve_exists": self.config.eve_path.is_file(),
            "dynamic_rules_path": str(self.config.dynamic_rules_path),
            "capabilities": self.capabilities.__dict__ if self.config.binary_path else None,
        }

    def add_dynamic_rule(self, rule_line: str, validate: bool = True) -> Dict[str, Any]:
        """
        Safely append a sanitized single-line Suricata rule (SID 9001000-9001099)
        to `ml_dynamic.rules`, validate with `suricata -T` (rolling back on error),
        and hot-reload via `suricatasc` when supported.
        """
        cleaned = rule_line.strip()
        if not cleaned or "\n" in cleaned or "\r" in cleaned:
            raise ValueError("Rule must be a non-empty single line without newline characters.")
        if not _RULE_HEADER_PATTERN.match(cleaned):
            raise ValueError("Rule must start with 'alert' or 'drop' followed by tcp/udp/icmp/ip.")

        sid_match = _SID_PATTERN.search(cleaned)
        if not sid_match:
            raise ValueError("Rule must include a valid 'sid:<int>;' option.")
        sid = int(sid_match.group(1))
        if not (SURICATA_ML_SID_MIN <= sid <= SURICATA_ML_SID_MAX):
            raise ValueError(
                f"Dynamic rule SID {sid} must be within reserved range "
                f"{SURICATA_ML_SID_MIN}-{SURICATA_ML_SID_MAX}."
            )

        rules_path = self.config.dynamic_rules_path
        rules_path.parent.mkdir(parents=True, exist_ok=True)
        existing_text = rules_path.read_text(encoding="utf-8") if rules_path.is_file() else ""

        existing_sids = {int(m.group(1)) for m in _SID_PATTERN.finditer(existing_text)}
        if sid in existing_sids:
            raise ValueError(f"Duplicate SID {sid} already exists in {rules_path.name}.")

        new_text = existing_text.rstrip() + ("\n" if existing_text.strip() else "") + cleaned + "\n"
        rules_path.write_text(new_text, encoding="utf-8")

        if validate:
            ok, out = self.validate_config()
            if not ok:
                rules_path.write_text(existing_text, encoding="utf-8")
                raise ValueError(f"Suricata rejected rule syntax (rolled back): {out[-400:]}")

        reloaded = False
        if self.config.binary_path and self.capabilities.unix_socket and shutil.which("suricatasc"):
            sc_proc = subprocess.run(
                ["suricatasc", "-c", "reload-rules"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            reloaded = sc_proc.returncode == 0

        return {
            "sid": sid,
            "rules_file": str(rules_path),
            "validated": validate,
            "hot_reloaded": reloaded,
        }


def parse_eve_line(raw_line: str) -> Optional[Dict[str, Any]]:
    """Parse one `eve.json` line, keeping only `flow`, `alert`, and `drop` events."""
    line = raw_line.strip()
    if not line:
        return None
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(event, dict):
        return None
    if event.get("event_type") not in _ALLOWED_EVE_TYPES:
        return None
    return event


def parse_tcp_flags(tcp_obj: Optional[Dict[str, Any]]) -> Dict[str, int]:
    """Extract binary TCP flag indicators from Suricata boolean fields or hex bitmask."""
    flags = {
        "flag_syn": 0,
        "flag_ack": 0,
        "flag_fin": 0,
        "flag_rst": 0,
        "flag_psh": 0,
        "flag_urg": 0,
    }
    if not isinstance(tcp_obj, dict):
        return flags

    bool_map = {
        "syn": "flag_syn",
        "ack": "flag_ack",
        "fin": "flag_fin",
        "rst": "flag_rst",
        "psh": "flag_psh",
        "urg": "flag_urg",
    }
    for src_key, dst_key in bool_map.items():
        if tcp_obj.get(src_key):
            flags[dst_key] = 1

    hex_raw = tcp_obj.get("tcp_flags")
    if isinstance(hex_raw, str) and hex_raw.strip():
        try:
            mask = int(hex_raw.strip(), 16)
            if mask & 0x01:
                flags["flag_fin"] = 1
            if mask & 0x02:
                flags["flag_syn"] = 1
            if mask & 0x04:
                flags["flag_rst"] = 1
            if mask & 0x08:
                flags["flag_psh"] = 1
            if mask & 0x10:
                flags["flag_ack"] = 1
            if mask & 0x20:
                flags["flag_urg"] = 1
        except ValueError:
            pass
    return flags


def _parse_iso_duration(start_str: Optional[str], end_str: Optional[str]) -> float:
    if not start_str or not end_str:
        return 0.0
    try:
        t0 = datetime.fromisoformat(str(start_str).replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(str(end_str).replace("Z", "+00:00"))
        return max(0.0, (t1 - t0).total_seconds())
    except ValueError:
        return 0.0


def eve_flow_to_ml_dict(eve_event: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a Suricata `event_type == 'flow'` record into `NIDPSPipeline.predict_flow()` input."""
    if eve_event.get("event_type") != "flow":
        raise ValueError(f"Expected event_type='flow', got {eve_event.get('event_type')!r}.")

    flow_obj = eve_event.get("flow") or {}
    proto = str(eve_event.get("proto", "TCP")).upper()
    src_port = int(eve_event.get("src_port", 0) or 0)
    dst_port = int(eve_event.get("dest_port", eve_event.get("dst_port", 0)) or 0)

    duration_s = flow_obj.get("age")
    if duration_s is None:
        duration_s = _parse_iso_duration(flow_obj.get("start"), flow_obj.get("end"))
    duration_s = max(0.0, float(duration_s))

    total_bytes = int(flow_obj.get("bytes_toserver", 0) or 0) + int(flow_obj.get("bytes_toclient", 0) or 0)
    total_packets = int(flow_obj.get("pkts_toserver", 0) or 0) + int(flow_obj.get("pkts_toclient", 0) or 0)
    total_packets = max(1, total_packets)

    tcp_flags = parse_tcp_flags(eve_event.get("tcp")) if proto == "TCP" else parse_tcp_flags(None)

    return {
        "flow_id": eve_event.get("flow_id"),
        "timestamp": eve_event.get("timestamp"),
        "src_ip": eve_event.get("src_ip"),
        "dst_ip": eve_event.get("dest_ip", eve_event.get("dst_ip")),
        "src_port": src_port,
        "dst_port": dst_port,
        "duration_s": duration_s,
        "bytes": total_bytes,
        "packets": total_packets,
        "tos": int(eve_event.get("tos", 0) or 0),
        "proto_tcp": 1 if proto == "TCP" else 0,
        "proto_udp": 1 if proto == "UDP" else 0,
        "proto_icmp": 1 if proto == "ICMP" else 0,
        **tcp_flags,
        "is_encrypted_port": 1 if dst_port in ENCRYPTED_PORTS else 0,
    }


def extract_suricata_alert(eve_event: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a Suricata `alert` or `drop` event for Decision Fusion correlation."""
    ev_type = eve_event.get("event_type")
    if ev_type not in ("alert", "drop"):
        raise ValueError(f"Expected event_type='alert' or 'drop', got {ev_type!r}.")

    alert_obj = eve_event.get("alert") or {}
    sid = int(alert_obj.get("signature_id", 0) or 0)
    action = str(alert_obj.get("action") or ("blocked" if ev_type == "drop" else "allowed")).lower()

    return {
        "flow_id": eve_event.get("flow_id"),
        "timestamp": eve_event.get("timestamp"),
        "event_type": ev_type,
        "action": "DROP" if (ev_type == "drop" or action == "blocked") else "ALERT",
        "sid": sid,
        "signature": alert_obj.get("signature", ""),
        "category": alert_obj.get("category", ""),
        "severity": int(alert_obj.get("severity", 3) or 3),
        "is_ml_generated_sid": SURICATA_ML_SID_MIN <= sid <= SURICATA_ML_SID_MAX,
        "src_ip": eve_event.get("src_ip"),
        "dst_ip": eve_event.get("dest_ip", eve_event.get("dst_ip")),
        "src_port": int(eve_event.get("src_port", 0) or 0),
        "dst_port": int(eve_event.get("dest_port", eve_event.get("dst_port", 0)) or 0),
        "proto": str(eve_event.get("proto", "")).upper(),
    }


def _cli_main() -> int:
    parser = argparse.ArgumentParser(description="Layer 1 Suricata Engine CLI (Windows/Linux)")
    parser.add_argument("--check", action="store_true", help="Validate binary, interfaces, and suricata -T")
    parser.add_argument("--list-interfaces", action="store_true", help="List active capture interfaces")
    parser.add_argument("--live", action="store_true", help="Start live Suricata Npcap/IDS capture")
    parser.add_argument("--interface", default="auto", help="Adapter name, IP, NPF device, or 'auto'")
    parser.add_argument("--duration", type=int, default=0, help="Optional seconds before auto-stop (0 = Ctrl+C)")
    parser.add_argument("--pcap", type=str, default=None, help="Replay offline PCAP file and summarize eve.json")
    args = parser.parse_args()

    engine = SuricataEngine()

    if args.list_interfaces:
        adapters = engine.list_interfaces()
        print(json.dumps(adapters, indent=2))
        return 0

    if args.check:
        adapters = engine.list_interfaces()
        auto_iface = engine.resolve_interface("auto") if adapters else "none"
        ok, out = engine.validate_config()
        summary = {
            "status": engine.status(),
            "active_adapters": adapters,
            "auto_selected_interface": auto_iface,
            "config_valid": ok,
        }
        print(json.dumps(summary, indent=2))
        if not ok:
            print(out, file=sys.stderr)
            return 1
        return 0

    if args.pcap:
        rc, out, eve_path = engine.run_pcap(Path(args.pcap))
        counts = {"flow": 0, "alert": 0, "drop": 0}
        if eve_path.is_file():
            for line in eve_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                ev = parse_eve_line(line)
                if ev:
                    counts[ev["event_type"]] = counts.get(ev["event_type"], 0) + 1
        print(json.dumps({"returncode": rc, "eve_path": str(eve_path), "counts": counts}, indent=2))
        return rc

    if args.live:
        resolved = engine.resolve_interface(args.interface)
        pid = engine.start_live(interface=resolved, mode="ids")
        print(f"Suricata live capture started (PID={pid}, device={resolved})")
        print(f"Telemetry log: {engine.config.eve_path}")
        try:
            if args.duration > 0:
                deadline = time.time() + args.duration
                while time.time() < deadline and engine.is_running():
                    time.sleep(0.5)
            else:
                while engine.is_running():
                    time.sleep(1.0)
        except KeyboardInterrupt:
            pass
        finally:
            code = engine.stop()
            if not engine.is_running() and code not in (0, None):
                stderr_out = ""
                if engine._process and engine._process.stderr:
                    stderr_out = engine._process.stderr.read()
                print(f"Suricata exited with code {code}: {stderr_out}".strip(), file=sys.stderr)
            else:
                print(f"Suricata stopped (code={code}).")
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(_cli_main())
