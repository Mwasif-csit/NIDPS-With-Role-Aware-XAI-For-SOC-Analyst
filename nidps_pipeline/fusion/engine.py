"""
Conflict-Free Enterprise Decision Fusion Engine & Alert Deduplicator.
"""
from __future__ import annotations

import ipaddress
import threading
import time
import uuid
from collections import OrderedDict
from typing import Any, Callable, Dict, Optional, Tuple

from .config import FusionConfig
from .taxonomy import (
    HIGH_SEVERITY_BLOCKABLE_CLASSES,
    compute_composite_risk_score,
    get_mitre_metadata,
    map_suricata_to_canonical_class,
)


class AlertDeduplicator:
    """
    Thread-safe bounded LRU + TTL deduplicator keyed by
    `(src_ip, final_verdict, canonical_attack_class)`.
    Prevents alert storms on the SOC dashboard while preserving exact occurrence counts.
    """

    def __init__(
        self,
        window_s: float = 10.0,
        maxsize: int = 20_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if window_s <= 0 or maxsize <= 0:
            raise ValueError("window_s and maxsize must be positive.")
        self.window_s = float(window_s)
        self.maxsize = int(maxsize)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: "OrderedDict[Tuple[str, str, str], Tuple[float, int]]" = OrderedDict()

    def check_and_record(
        self,
        src_ip: Optional[str],
        final_verdict: str,
        canonical_class: str,
    ) -> Tuple[bool, int]:
        """Return `(is_duplicate, occurrence_count)` within the active dedup window."""
        if final_verdict == "BENIGN":
            return False, 1

        key = (str(src_ip or "unknown"), str(final_verdict), str(canonical_class))
        now = self._clock()
        with self._lock:
            expired = [k for k, (exp, _) in self._entries.items() if exp <= now]
            for k in expired:
                del self._entries[k]

            if key in self._entries:
                exp, count = self._entries[key]
                new_count = count + 1
                self._entries[key] = (exp, new_count)
                self._entries.move_to_end(key)
                return True, new_count

            self._entries[key] = (now + self.window_s, 1)
            if len(self._entries) > self.maxsize:
                self._entries.popitem(last=False)
            return False, 1


class DecisionFusionEngine:
    """
    Deterministic, conflict-free Decision Fusion Engine.

    Correlates Layer 3 ML predictions (`KNOWN_ATTACK`, `BEHAVIORAL_ANOMALY`, `BENIGN`)
    with Layer 1/2 Suricata signature telemetry (`DROP`, `ALERT`, `CLEAN`) to emit one
    auditable unified verdict per flow.
    """

    def __init__(
        self,
        config: Optional[FusionConfig] = None,
        deduplicator: Optional[AlertDeduplicator] = None,
    ) -> None:
        self.config = config or FusionConfig()
        self.deduplicator = deduplicator or AlertDeduplicator(
            window_s=self.config.dedup_window_s,
            maxsize=self.config.dedup_maxsize,
        )

    @staticmethod
    def _is_informational_suricata_alert(suricata_alert: Optional[Dict[str, Any]]) -> bool:
        """Return True for low-severity informational Suricata notices (not attack signatures)."""
        if not suricata_alert:
            return False
        action = str(suricata_alert.get("action", "ALERT")).upper()
        if action != "ALERT" or bool(suricata_alert.get("is_ml_generated_sid", False)):
            return False
        try:
            sev = int(suricata_alert.get("severity", 3) or 3)
        except (TypeError, ValueError):
            sev = 3
        sig = str(suricata_alert.get("signature") or "").upper()
        return sev >= 3 and sig.startswith(("ET INFO ", "ET FILE_SHARING ", "SURICATA STREAM"))

    @staticmethod
    def _is_benign_lan_discovery(ml_envelope: Dict[str, Any]) -> bool:
        """Return True for standard OS link-local multicast/broadcast discovery (mDNS/LLMNR/SSDP)."""
        proto = str(ml_envelope.get("proto") or "").upper()
        if proto != "UDP":
            return False
        try:
            dport = int(ml_envelope.get("dst_port") or 0)
        except (TypeError, ValueError):
            return False
        if dport not in {5353, 5355, 1900, 137, 138, 7899}:
            return False
        dst_ip = str(ml_envelope.get("dst_ip") or "").strip().lower()
        return (
            dst_ip.startswith("224.0.0.")
            or dst_ip == "255.255.255.255"
            or dst_ip.startswith("ff02:")
        )

    @staticmethod
    def _is_benign_outbound_https_syn(ml_envelope: Dict[str, Any]) -> bool:
        """Return True for normal client Happy-Eyeballs speculative SYN-only :443 flows."""
        proto = str(ml_envelope.get("proto") or "").upper()
        try:
            dport = int(ml_envelope.get("dst_port") or 0)
        except (TypeError, ValueError):
            return False
        if proto != "TCP" or dport != 443:
            return False
        raw = ml_envelope.get("raw_flow") or {}
        if not raw:
            return False
        try:
            pkts = float(raw.get("packets") or 0)
            syn = int(raw.get("flag_syn") or 0)
            ack = int(raw.get("flag_ack") or 0)
            uniq_ports = float(raw.get("src_unique_dst_ports_60s") or 1)
        except (TypeError, ValueError):
            return False
        if not (pkts <= 2 and syn == 1 and ack == 0 and uniq_ports <= 2):
            return False
        try:
            src_addr = ipaddress.ip_address(str(ml_envelope.get("src_ip") or "").strip())
            dst_addr = ipaddress.ip_address(str(ml_envelope.get("dst_ip") or "").strip())
        except ValueError:
            return False
        return (src_addr.is_private or src_addr.is_global) and not dst_addr.is_private and src_addr.is_private

    def fuse(
        self,
        ml_envelope: Dict[str, Any],
        suricata_alert: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Fuse ML envelope and optional correlated Suricata alert into one unified decision."""
        t0 = time.perf_counter()
        ml_res = ml_envelope.get("ml_result") or {}
        ml_verdict = str(ml_res.get("verdict", "BENIGN"))
        ml_class = str(ml_res.get("predicted_class", "benign"))
        atk_prob = float(ml_res.get("attack_probability", 0.0) or 0.0)

        conflict_resolved = False
        conflict_note = ""
        manual_approval = True
        ips_mode = "ADVISORY_ONLY"

        # Suppress non-actionable informational Suricata notices (e.g. ET INFO / pip / DoH)
        if self._is_informational_suricata_alert(suricata_alert):
            suricata_alert = None

        # Determine Suricata state with Guardrail 1 (Reserved ML SIDs 9001000-9001099)
        if suricata_alert is None:
            sur_state = "CLEAN"
            is_ml_sid = False
        else:
            sur_state = str(suricata_alert.get("action", "ALERT")).upper()
            is_ml_sid = bool(suricata_alert.get("is_ml_generated_sid", False))

        # Guardrail 1: Never treat ML's own dynamic rules as independent Suricata confirmation
        if suricata_alert is not None and is_ml_sid:
            canonical_class = (
                ml_class
                if ml_verdict == "KNOWN_ATTACK"
                else map_suricata_to_canonical_class(suricata_alert)
            )
            if sur_state == "DROP":
                final_verdict = "ML_ENFORCED_BLOCK"
                severity = "HIGH"
                rec_action = "LOG_AND_EXPLAIN_BLOCKED"
                reason = (
                    f"Flow blocked inline by ML-generated Suricata rule (SID {suricata_alert.get('sid')}); "
                    f"prevented feedback self-confirmation."
                )
            else:
                final_verdict = "ML_ENFORCED_ALERT"
                severity = "MEDIUM"
                rec_action = "REVIEW_ML_RULE_ALERT"
                reason = (
                    f"Flow matched ML-generated Suricata alert rule (SID {suricata_alert.get('sid')})."
                )
            requires_xai = True

        # Guardrail 2: Deterministic Asymmetric Matrix (Independent Suricata vs ML)
        elif sur_state == "DROP":
            if ml_verdict in ("KNOWN_ATTACK", "BEHAVIORAL_ANOMALY"):
                final_verdict = "CONFIRMED_BLOCKED_ATTACK"
                severity = "CRITICAL"
                canonical_class = (
                    ml_class if ml_verdict == "KNOWN_ATTACK" else map_suricata_to_canonical_class(suricata_alert)
                )
                rec_action = "LOG_AND_EXPLAIN_BLOCKED"
                reason = (
                    f"Suricata inline IPS dropped flow (SID {suricata_alert.get('sid')}) and ML "
                    f"confirmed {ml_verdict} ({canonical_class})."
                )
            else:
                final_verdict = "SIGNATURE_BLOCKED_ONLY"
                severity = "HIGH"
                canonical_class = map_suricata_to_canonical_class(suricata_alert)
                rec_action = "AUDIT_INLINE_DROP"
                conflict_resolved = True
                conflict_note = (
                    "Suricata inline IPS dropped packet payload while NetFlow ML scored BENIGN; "
                    "preserving inline block and flagging for analyst audit."
                )
                reason = conflict_note
            requires_xai = True

        elif sur_state == "ALERT":
            if ml_verdict == "KNOWN_ATTACK":
                final_verdict = "DUAL_CONFIRMED_ATTACK"
                severity = "CRITICAL"
                canonical_class = ml_class
                if self.config.allow_auto_drop_on_dual_confirm:
                    rec_action = "AUTO_IPS_DROP"
                    ips_mode = "POLICY_AUTO_ENFORCE"
                    manual_approval = False
                else:
                    rec_action = "RECOMMEND_IPS_DROP"
                reason = (
                    f"Dual confirmation: Suricata SID {suricata_alert.get('sid')} + ML "
                    f"4-Class '{ml_class}' (p={atk_prob:.3f})."
                )
            elif ml_verdict == "BEHAVIORAL_ANOMALY":
                final_verdict = "SIGNATURE_WITH_ANOMALY"
                severity = "HIGH"
                canonical_class = map_suricata_to_canonical_class(suricata_alert)
                rec_action = "ESCALATE_TIER2_TRIAGE"
                reason = (
                    f"Suricata alert (SID {suricata_alert.get('sid')}) corroborated by "
                    f"Isolation Forest behavioral anomaly."
                )
            else:
                final_verdict = "PAYLOAD_SIGNATURE_ALERT"
                sur_sev = int(suricata_alert.get("severity", 3) or 3)
                severity = "HIGH" if sur_sev == 1 else "MEDIUM"
                canonical_class = map_suricata_to_canonical_class(suricata_alert)
                rec_action = "ESCALATE_TIER2_TRIAGE"
                conflict_resolved = True
                conflict_note = (
                    "Payload-level Suricata signature triggered while NetFlow ML scored BENIGN; "
                    "trusting signature for Tier-2 payload triage without blind auto-block."
                )
                reason = conflict_note
            requires_xai = True

        else:  # sur_state == "CLEAN"
            if ml_verdict != "BENIGN" and (
                self._is_benign_lan_discovery(ml_envelope)
                or self._is_benign_outbound_https_syn(ml_envelope)
            ):
                final_verdict = "BENIGN"
                severity = "INFO"
                canonical_class = "benign"
                rec_action = "ALLOW"
                reason = "Harmless LAN discovery or outbound HTTPS Happy-Eyeballs handshake filtered as benign."
                requires_xai = False

            elif ml_verdict == "KNOWN_ATTACK":
                final_verdict = "ML_EVASION_ATTACK"
                canonical_class = ml_class
                severity = (
                    "HIGH"
                    if (
                        canonical_class in HIGH_SEVERITY_BLOCKABLE_CLASSES
                        or atk_prob >= self.config.ml_high_conf_threshold
                    )
                    else "MEDIUM"
                )
                if canonical_class in HIGH_SEVERITY_BLOCKABLE_CLASSES:
                    rec_action = "RECOMMEND_IPS_DROP"
                elif canonical_class in ("reconnaissance", "service-probe"):
                    rec_action = "RECOMMEND_IDS_ALERT_RATE_LIMIT"
                else:
                    rec_action = "ESCALATE_TIER2_TRIAGE"
                reason = (
                    f"No Suricata signature matched. The ML model predicts '{ml_class}' "
                    f"(p={atk_prob:.3f}); this is uncorroborated evidence and requires analyst review."
                )
                requires_xai = True

            elif ml_verdict == "BEHAVIORAL_ANOMALY":
                final_verdict = "ZERO_DAY_SUSPECT"
                severity = "MEDIUM"
                canonical_class = "behavioral-anomaly"
                rec_action = "REVIEW_BEHAVIORAL_ANOMALY"
                reason = (
                    f"Isolation Forest flagged behavioral anomaly evidence "
                    f"(score={ml_res.get('anomaly_score')}); advisory only, not a confirmed zero-day or attack."
                )
                requires_xai = True

            else:
                final_verdict = "BENIGN"
                severity = "INFO"
                canonical_class = "benign"
                rec_action = "ALLOW"
                reason = "Both Suricata and ML classified flow as benign."
                requires_xai = False

        mitre = get_mitre_metadata(canonical_class)
        risk_score = compute_composite_risk_score(ml_res, suricata_alert, final_verdict)
        is_dup, occ_count = self.deduplicator.check_and_record(
            ml_envelope.get("src_ip"),
            final_verdict,
            canonical_class,
        )
        fusion_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return {
            "decision_id": str(uuid.uuid4()),
            "flow_id": ml_envelope.get("flow_id"),
            "timestamp": ml_envelope.get("timestamp"),
            "src_ip": ml_envelope.get("src_ip"),
            "dst_ip": ml_envelope.get("dst_ip"),
            "src_port": ml_envelope.get("src_port"),
            "dst_port": ml_envelope.get("dst_port"),
            "proto": ml_envelope.get("proto"),
            "final_verdict": final_verdict,
            "severity": severity,
            "risk_score": risk_score,
            "canonical_attack_class": canonical_class,
            "mitre_attack": mitre,
            "recommended_action": rec_action,
            "ips_action_mode": ips_mode,
            "manual_approval_required": manual_approval,
            "requires_xai": requires_xai,
            "decision_reason": reason,
            "conflict_resolved": conflict_resolved,
            "conflict_note": conflict_note,
            "occurrence_count": occ_count,
            "suppressed_duplicate": is_dup,
            "fusion_ms": fusion_ms,
            "evidence": {
                "ml": {
                    "verdict": ml_verdict,
                    "predicted_class": ml_class,
                    "classification_source": ml_res.get("classification_source"),
                    "attack_probability": atk_prob,
                    "anomaly_score": ml_res.get("anomaly_score"),
                    "inference_ms": ml_envelope.get("inference_ms"),
                },
                "suricata": suricata_alert,
            },
            "raw_flow": ml_envelope.get("raw_flow"),
        }
