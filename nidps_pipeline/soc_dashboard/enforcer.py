"""Safe Human-in-the-Loop IPS Enforcer with Allowlist & TTL Management."""
from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path
from typing import Any, Dict, Optional

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from config import SURICATA_ML_SID_MAX, SURICATA_ML_SID_MIN
from suricata_layer import SuricataEngine

from .config import DashboardConfig
from .store import SIEMStore

_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")


class SafeIPSEnforcer:
    """
    Safely enforces analyst-approved IPS rules with:
      - Protected Allowlist / Safelist checks (gateway, DNS, localhost)
      - Reserved ML SID allocation (`9001000-9001099`)
      - TTL-bound rule tracking in `SIEMStore`
      - Safe delegation to Layer 1 `SuricataEngine.add_dynamic_rule()`
    """

    def __init__(
        self,
        config: Optional[DashboardConfig] = None,
        store: Optional[SIEMStore] = None,
        suricata_engine: Optional[SuricataEngine] = None,
    ) -> None:
        self.config = config or DashboardConfig()
        self.store = store or SIEMStore(self.config.db_path)
        self.suricata_engine = suricata_engine or SuricataEngine()

    def _validate_target_ip(self, raw_ip: Any) -> str:
        if raw_ip is None:
            raise ValueError("Missing source IP for IPS enforcement.")
        ip_str = str(ipaddress.ip_address(str(raw_ip).strip()))
        if ip_str in self.config.allowlist_ips:
            raise ValueError(f"Protected IP {ip_str} is on the SOC allowlist and cannot be blocked.")
        return ip_str

    def _allocate_next_sid(self) -> int:
        rules_path = self.suricata_engine.config.dynamic_rules_path
        existing_sids = set()
        if rules_path.is_file():
            text = rules_path.read_text(encoding="utf-8", errors="ignore")
            existing_sids.update(int(m.group(1)) for m in _SID_RE.finditer(text))
        for r in self.store.list_enforced_rules(active_only=False):
            existing_sids.add(int(r["sid"]))

        for sid in range(SURICATA_ML_SID_MIN, SURICATA_ML_SID_MAX + 1):
            if sid not in existing_sids:
                return sid
        raise RuntimeError("No free SIDs remaining in reserved range 9001000-9001099.")

    def approve_and_enforce(
        self,
        decision: Dict[str, Any],
        xai_bundle: Optional[Dict[str, Any]] = None,
        approved_by_role: str = "tier2",
        ttl_minutes: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Validate allowlist, write dynamic Suricata rule, and record TTL in SIEMStore."""
        src_ip = self._validate_target_ip(decision.get("src_ip"))
        ttl = int(ttl_minutes or self.config.default_rule_ttl_minutes)
        if ttl <= 0:
            raise ValueError("ttl_minutes must be positive.")

        verdict = decision.get("final_verdict", "ML_EVASION_ATTACK")
        if verdict == "BENIGN":
            raise ValueError("Cannot enforce an IPS block rule on a BENIGN flow.")

        # Prefer Tier-2/3 XAI rule template if available, else build sanitized Suricata drop rule
        template_rule = None
        if xai_bundle:
            roles = xai_bundle.get("roles") or {}
            t2 = roles.get("tier2") or {}
            t3 = roles.get("tier3") or {}
            tmpl = (t2.get("enforcement_templates") or t3.get("enforcement_templates") or {})
            template_rule = tmpl.get("suricata")

        sid = self._allocate_next_sid()
        if template_rule and not template_rule.startswith("#") and "\n" not in template_rule:
            # Replace template SID with freshly allocated non-conflicting SID
            if _SID_RE.search(template_rule):
                rule_text = _SID_RE.sub(f"sid:{sid};", template_rule, count=1)
            else:
                rule_text = template_rule
        else:
            proto = str(decision.get("proto", "tcp")).lower()
            if proto not in ("tcp", "udp", "icmp"):
                proto = "tcp"
            dst_port = decision.get("dst_port", "any")
            if proto == "icmp" or dst_port is None:
                port_str = "any"
            else:
                port_text = str(dst_port).strip().lower()
                if port_text in {"", "any", "0"}:
                    port_str = "any"
                else:
                    port_int = int(port_text)
                    if not 1 <= port_int <= 65535:
                        raise ValueError("dst_port must be between 1 and 65535.")
                    port_str = str(port_int)
            safe_verdict = re.sub(r"[^A-Za-z0-9_.\- /]+", "_", str(verdict)).strip() or "UNKNOWN"
            safe_attack_class = (
                re.sub(
                    r"[^A-Za-z0-9_.\- /]+",
                    "_",
                    str(decision.get("canonical_attack_class") or "unknown"),
                ).strip()
                or "unknown"
            )
            action_kw = "alert" if verdict == "ZERO_DAY_SUSPECT" else "drop"
            rule_text = (
                f'{action_kw} {proto} {src_ip} any -> $HOME_NET {port_str} '
                f'(msg:"NIDPS {safe_verdict} [{safe_attack_class}]"; sid:{sid}; rev:1;)'
            )

        sur_res = self.suricata_engine.add_dynamic_rule(
            rule_text,
            validate=self.config.validate_suricata_on_approve,
        )
        stored = self.store.save_enforced_rule(
            decision_id=str(decision.get("decision_id")),
            sid=int(sur_res["sid"]),
            src_ip=src_ip,
            rule_text=rule_text,
            platform="suricata",
            approved_by_role=approved_by_role,
            ttl_minutes=ttl,
        )
        stored["hot_reloaded"] = sur_res.get("hot_reloaded", False)
        return stored

    def revoke_rule(self, rule_id: int) -> Optional[Dict[str, Any]]:
        """Mark an enforced rule as REVOKED in SIEMStore and remove it from ml_dynamic.rules."""
        revoked = self.store.revoke_rule(rule_id)
        if not revoked:
            return None

        sid = int(revoked["sid"])
        rules_path = self.suricata_engine.config.dynamic_rules_path
        if rules_path.is_file():
            lines = rules_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            kept = [ln for ln in lines if f"sid:{sid};" not in ln]
            rules_path.write_text("\n".join(kept) + "\n", encoding="utf-8")
        return revoked
