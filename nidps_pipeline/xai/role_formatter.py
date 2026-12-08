"""
Enterprise Role-Aware XAI Formatter (Tier-1 / Tier-2 / Tier-3) & Sanitized Windows Firewall Rule Builder.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, Optional


def _sanitize_ip_strict(raw_ip: Any) -> Optional[str]:
    if raw_ip is None:
        return None
    try:
        return str(ipaddress.ip_address(str(raw_ip).strip()))
    except ValueError:
        return None


def _sanitize_port_strict(raw_port: Any) -> Optional[int]:
    if raw_port is None:
        return None
    try:
        port_int = int(raw_port)
        if 1 <= port_int <= 65535:
            return port_int
    except (TypeError, ValueError):
        pass
    return None


def build_windows_firewall_rule(
    src_ip: Any,
    dst_port: Any,
    proto: Any,
    verdict: str,
    recommended_action: str,
) -> str:
    """
    Generate a sanitized advisory `netsh advfirewall` command for Windows hosts.
    Returns comment-only guidance for BENIGN, ZERO_DAY_SUSPECT, or non-blocking verdicts.
    """
    if verdict in ("BENIGN", "ZERO_DAY_SUSPECT", "PAYLOAD_SIGNATURE_ALERT"):
        return "# Advisory only — no automatic Windows Firewall block recommended for this verdict"
    if "DROP" not in str(recommended_action).upper() and "BLOCK" not in str(verdict).upper():
        return "# Advisory only — rate-limit or Tier-2 triage recommended"

    clean_ip = _sanitize_ip_strict(src_ip)
    if clean_ip is None:
        return "# Invalid or missing source IP — cannot generate Windows Firewall rule"

    proto_str = str(proto or "TCP").upper()
    if proto_str not in ("TCP", "UDP", "ICMP"):
        proto_str = "TCP"

    port_num = _sanitize_port_strict(dst_port)
    rule_name = f"NIDPS_BLOCK_{clean_ip}_{proto_str}"
    if proto_str in ("TCP", "UDP") and port_num is not None:
        return (
            f'netsh advfirewall firewall add rule name="{rule_name}" '
            f'dir=in action=block protocol={proto_str} remoteip={clean_ip} localport={port_num}'
        )
    return (
        f'netsh advfirewall firewall add rule name="{rule_name}" '
        f'dir=in action=block protocol={proto_str} remoteip={clean_ip}'
    )


class EnterpriseRoleFormatter:
    """
    Combines Layer 4 Fused Decisions with `RoleAwareXAIEngine` TreeSHAP outputs
    into tailored Tier-1, Tier-2, and Tier-3 SOC Analyst views.
    """

    @staticmethod
    def format_bundle(
        fused_decision: Dict[str, Any],
        raw_role_outputs: Dict[str, Dict[str, Any]],
        xai_ms: float,
    ) -> Dict[str, Any]:
        t1_raw = raw_role_outputs.get("tier1", {})
        t2_raw = raw_role_outputs.get("tier2", {})
        t3_raw = raw_role_outputs.get("tier3", {})

        final_verdict = fused_decision.get("final_verdict", "UNKNOWN")
        severity = fused_decision.get("severity", "MEDIUM")
        risk_score = fused_decision.get("risk_score", 0.0)
        canonical_cls = fused_decision.get("canonical_attack_class", "unclassified-known-attack")
        mitre = fused_decision.get("mitre_attack") or {}
        rec_action = fused_decision.get("recommended_action", "REVIEW")
        occ_count = fused_decision.get("occurrence_count", 1)
        src_ip = fused_decision.get("src_ip")
        dst_ip = fused_decision.get("dst_ip")
        dst_port = fused_decision.get("dst_port")
        proto = fused_decision.get("proto", "TCP")

        sur_evidence = (fused_decision.get("evidence") or {}).get("suricata")
        ml_evidence = (fused_decision.get("evidence") or {}).get("ml") or {}

        sur_summary = (
            f"Suricata {sur_evidence.get('action')} SID {sur_evidence.get('sid')}: "
            f"{sur_evidence.get('signature')}"
            if sur_evidence
            else "No Suricata signature matched; ML-only prediction is unconfirmed and requires analyst review."
        )

        # Enforcement templates (Suricata + iptables + Windows Firewall)
        base_ips = t2_raw.get("ips_prevention_rules") or t3_raw.get("ips_prevention_rules") or {}
        win_fw = build_windows_firewall_rule(src_ip, dst_port, proto, final_verdict, rec_action)
        enforcement_templates = {
            "action": rec_action,
            "suricata": base_ips.get("suricata", "# No Suricata rule generated"),
            "iptables": base_ips.get("iptables", "# No iptables rule generated"),
            "windows_firewall": win_fw,
            "mode": fused_decision.get("ips_action_mode", "ADVISORY_ONLY"),
            "manual_approval_required": fused_decision.get("manual_approval_required", True),
        }

        roles_view: Dict[str, Any] = {}

        if t1_raw:
            roles_view["tier1"] = {
                "soc_role": "Tier-1 SOC Analyst (Fast Triage)",
                "headline": (
                    f"[{severity}] {final_verdict} ({canonical_cls}) from {src_ip} -> "
                    f"{dst_ip}:{dst_port} (Risk {risk_score}/100, x{occ_count})"
                ),
                "final_verdict": final_verdict,
                "severity": severity,
                "risk_score": risk_score,
                "canonical_attack_class": canonical_cls,
                "occurrence_count": occ_count,
                "suricata_summary": sur_summary,
                "top_3_shap_drivers": t1_raw.get("top_3_grouped_reasons", []),
                "triage_summary": t1_raw.get("triage_summary", []),
                "recommended_next_step": rec_action,
                "manual_approval_required": fused_decision.get("manual_approval_required", True),
            }

        if t2_raw:
            roles_view["tier2"] = {
                "soc_role": "Tier-2 SOC Analyst (Incident Response)",
                "final_verdict": final_verdict,
                "severity": severity,
                "risk_score": risk_score,
                "canonical_attack_class": canonical_cls,
                "mitre_attack": mitre,
                "decision_reason": fused_decision.get("decision_reason", ""),
                "conflict_resolved": fused_decision.get("conflict_resolved", False),
                "conflict_note": fused_decision.get("conflict_note", ""),
                "suricata_evidence": sur_evidence,
                "tcp_flags_decomposed": t2_raw.get("tcp_flags_decomposed", {}),
                "top_10_feature_attributions": t2_raw.get("top_10_feature_attributions", []),
                "multiclass_top_5_drivers": t2_raw.get("multiclass_top_5_drivers", []),
                "counterfactual_insight": t2_raw.get("counterfactual_insight", ""),
                "enforcement_templates": enforcement_templates,
            }

        if t3_raw:
            roles_view["tier3"] = {
                "soc_role": "Tier-3 Threat Hunter / ML Engineer",
                "final_verdict": final_verdict,
                "severity": severity,
                "risk_score": risk_score,
                "mitre_attack": mitre,
                "ml_evidence": ml_evidence,
                "suricata_evidence": sur_evidence,
                "raw_flow": fused_decision.get("raw_flow"),
                "grouped_shap": t3_raw.get("grouped_shap", []),
                "all_feature_attributions": t3_raw.get("all_feature_attributions", []),
                "multiclass_all_feature_attributions": t3_raw.get("multiclass_all_feature_attributions", []),
                "enforcement_templates": enforcement_templates,
                "latency_breakdown_ms": {
                    "ml_inference_ms": ml_evidence.get("inference_ms"),
                    "decision_fusion_ms": fused_decision.get("fusion_ms"),
                    "async_xai_ms": round(xai_ms, 3),
                },
                "governance_note": t3_raw.get("governance_note", ""),
            }

        return {
            "decision_id": fused_decision.get("decision_id"),
            "flow_id": fused_decision.get("flow_id"),
            "timestamp": fused_decision.get("timestamp"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": fused_decision.get("src_port"),
            "dst_port": dst_port,
            "proto": proto,
            "final_verdict": final_verdict,
            "severity": severity,
            "risk_score": risk_score,
            "canonical_attack_class": canonical_cls,
            "xai_ms": round(xai_ms, 3),
            "roles": roles_view,
        }
