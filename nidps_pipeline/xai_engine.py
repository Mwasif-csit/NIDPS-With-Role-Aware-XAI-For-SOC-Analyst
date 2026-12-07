"""
Role-Aware Explainable AI (XAI) Engine using TreeSHAP for SOC Analysts.

Supports Three Distinct SOC Personas:
  - Tier-1 SOC Analyst (Alert Triage):
      Plain-English top-3 grouped SHAP reasons, severity badge, confidence,
      and 1-click IPS containment recommendation.
  - Tier-2 SOC Analyst (Incident Response):
      Full feature-level TreeSHAP attributions, decomposed TCP flag breakdown,
      MITRE ATT&CK tactic/technique mapping, counterfactual remediation hint,
      and advisory Suricata / iptables rule templates for human review.
  - Tier-3 Threat Hunter / SOC Manager:
      Global SHAP feature importance summary, class-wise behavioral signatures,
      and Isolation Forest behavioral-anomaly triage queue.
"""
import ipaddress
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional
import warnings
import numpy as np
import pandas as pd
import shap

_PIPELINE_DIR = str(Path(__file__).resolve().parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

warnings.filterwarnings("ignore", message=".*TreeExplainer shap values output.*")

from config import (
    FEATURE_HUMAN_DESCRIPTIONS,
    MITRE_MAPPING,
    OPERATIONAL_FEATURES,
    OPERATIONAL_MULTICLASS_FEATURES,
    XAI_FEATURE_GROUPS,
)


class RoleAwareXAIEngine:
    """TreeSHAP-powered Role-Aware Explanation & IPS Policy Engine."""

    def __init__(
        self,
        lgbm_binary,
        lgbm_multiclass,
        feature_names: Optional[List[str]] = None,
        mc_feature_names: Optional[List[str]] = None,
    ):
        self.feature_names = feature_names or OPERATIONAL_FEATURES
        self.mc_feature_names = mc_feature_names or OPERATIONAL_MULTICLASS_FEATURES
        self.lgbm_binary = lgbm_binary
        self.lgbm_multiclass = lgbm_multiclass
        self._bin_booster = getattr(lgbm_binary, "booster_", None)
        self._mc_booster = getattr(lgbm_multiclass, "booster_", None)
        self.binary_explainer = shap.TreeExplainer(lgbm_binary)
        self.multiclass_explainer = shap.TreeExplainer(lgbm_multiclass)

    def _extract_binary_shap(self, X_row) -> np.ndarray:
        if self._bin_booster is not None:
            X_np = X_row.values if isinstance(X_row, pd.DataFrame) else np.asarray(X_row, dtype=np.float32)
            if X_np.shape[0] == 1:
                contrib = np.asarray(self._bin_booster.predict(X_np, pred_contrib=True, num_threads=1))
                return contrib[0, :-1].astype(float)
        vals = self.binary_explainer.shap_values(X_row)
        if isinstance(vals, list):
            arr = np.asarray(vals[1])[0]
        else:
            arr = np.asarray(vals)
            if arr.ndim == 3:
                arr = arr[0, :, 1]
            elif arr.ndim == 2:
                arr = arr[0]
        return arr.astype(float)

    def _extract_class_shap(self, X_row, class_idx: int) -> np.ndarray:
        if self._mc_booster is not None:
            X_np = X_row.values if isinstance(X_row, pd.DataFrame) else np.asarray(X_row, dtype=np.float32)
            if X_np.shape[0] == 1:
                n_f = len(self.mc_feature_names)
                contrib = np.asarray(self._mc_booster.predict(X_np, pred_contrib=True, num_threads=1))
                mat = contrib[0].reshape(-1, n_f + 1)
                return mat[class_idx, :-1].astype(float)
        vals = self.multiclass_explainer.shap_values(X_row)
        if isinstance(vals, list):
            arr = np.asarray(vals[class_idx])[0]
        else:
            arr = np.asarray(vals)
            if arr.ndim == 3:
                arr = arr[0, :, class_idx]
            else:
                arr = arr[0]
        return arr.astype(float)

    def _group_shap(self, shap_vec: np.ndarray) -> List[Dict[str, Any]]:
        feat_map = dict(zip(self.feature_names, shap_vec))
        grouped = []
        for group_name, cols in XAI_FEATURE_GROUPS.items():
            active_cols = [c for c in cols if c in feat_map]
            if not active_cols:
                continue
            total = sum(feat_map[c] for c in active_cols)
            top_feat = max(active_cols, key=lambda c: abs(feat_map[c]))
            grouped.append({
                "category": group_name,
                "shap_impact": round(float(total), 4),
                "direction": "INCREASES_THREAT_RISK" if total > 0 else "INDICATES_BENIGN",
                "primary_driver": top_feat,
                "plain_english": FEATURE_HUMAN_DESCRIPTIONS.get(top_feat, top_feat),
            })
        grouped.sort(key=lambda x: abs(x["shap_impact"]), reverse=True)
        return grouped

    @staticmethod
    def _sanitize_ip(raw_ip: Any) -> str:
        if raw_ip is None:
            return "<SRC_IP>"
        try:
            return str(ipaddress.ip_address(str(raw_ip).strip()))
        except ValueError:
            return "<SRC_IP>"

    @staticmethod
    def _sanitize_port(raw_port: Any) -> str:
        if raw_port is None or str(raw_port).strip().lower() == "any":
            return "any"
        try:
            port_int = int(raw_port)
            if 0 <= port_int <= 65535:
                return str(port_int)
        except (TypeError, ValueError):
            pass
        return "any"

    @staticmethod
    def _detect_protocol(meta: Dict[str, Any]) -> str:
        try:
            if int(meta.get("proto_udp", 0) or 0) == 1:
                return "udp"
            if int(meta.get("proto_icmp", 0) or 0) == 1:
                return "icmp"
        except (TypeError, ValueError):
            pass
        return "tcp"

    def _generate_ips_rules(
        self,
        predicted_class: str,
        flow_meta: Optional[Dict[str, Any]] = None,
        verdict: Optional[str] = None,
    ) -> Dict[str, Any]:
        meta = flow_meta or {}
        src_ip = self._sanitize_ip(meta.get("src_ip"))
        dst_port = self._sanitize_port(meta.get("dst_port", "any"))
        proto = self._detect_protocol(meta)
        mitre = MITRE_MAPPING.get(predicted_class, MITRE_MAPPING["behavioral-anomaly"])

        if verdict == "BEHAVIORAL_ANOMALY" or predicted_class == "behavioral-anomaly":
            sur_port = "any" if proto == "icmp" else dst_port
            sur = (
                f'alert {proto} {src_ip} any -> $HOME_NET {sur_port} '
                f'(msg:"NIDPS BEHAVIORAL_ANOMALY [Analyst Review]"; sid:9001098; rev:1;)'
            )
            return {
                "action": MITRE_MAPPING["behavioral-anomaly"]["ips_action"],
                "iptables": "# No automatic block recommended for an anomaly score alone",
                "suricata": sur,
                "mode": "ADVISORY_ONLY",
                "manual_approval_required": True,
            }

        if predicted_class == "unclassified-known-attack":
            sur_port = "any" if proto == "icmp" else dst_port
            sur = (
                f'alert {proto} {src_ip} any -> $HOME_NET {sur_port} '
                f'(msg:"NIDPS UNCLASSIFIED_KNOWN_ATTACK [Tier-2 Triage]"; sid:9001097; rev:1;)'
            )
            return {
                "action": MITRE_MAPPING["unclassified-known-attack"]["ips_action"],
                "iptables": f"# Escalate {src_ip} to Tier-2 analyst before blocking",
                "suricata": sur,
                "mode": "ADVISORY_ONLY",
                "manual_approval_required": True,
            }

        if predicted_class == "benign":
            return {
                "action": "ALLOW",
                "iptables": "# No block required — benign traffic",
                "suricata": "# No alert rule required",
                "mode": "ADVISORY_ONLY",
                "manual_approval_required": True,
            }

        sid_map = {
            "reconnaissance": 9001001,
            "brute-force": 9001002,
            "web-attack": 9001003,
            "service-probe": 9001004,
            "lateral-movement": 9001005,
        }
        sid = sid_map.get(predicted_class, 9001099)
        sur_port = "any" if proto == "icmp" else dst_port

        if predicted_class in ("reconnaissance", "service-probe"):
            ipt = (
                f"iptables -A INPUT -s {src_ip} -p {proto} -m limit --limit 5/min --limit-burst 10 -j ACCEPT "
                f"&& iptables -A INPUT -s {src_ip} -p {proto} -j DROP"
            )
            flags_opt = " flags:S,12;" if proto == "tcp" else ""
            sur = (
                f'alert {proto} {src_ip} any -> $HOME_NET {sur_port} '
                f'(msg:"NIDPS {predicted_class.upper()} [{mitre["technique_id"]}]";'
                f'{flags_opt} threshold:type threshold, track by_src, count 20, seconds 10; sid:{sid}; rev:1;)'
            )
        elif predicted_class == "lateral-movement":
            lm_port = dst_port if dst_port != "any" else "445"
            port_opt = f" --dport {lm_port}" if proto in ("tcp", "udp") else ""
            sur_lm_port = "any" if proto == "icmp" else lm_port
            ipt = (
                f"iptables -I FORWARD 1 -s {src_ip} -p {proto}{port_opt} -j DROP  "
                f"# CRITICAL Lateral Movement Isolation"
            )
            sur = (
                f'drop {proto} {src_ip} any -> $HOME_NET {sur_lm_port} '
                f'(msg:"NIDPS CRITICAL Lateral Movement [{mitre["technique_id"]}]"; sid:{sid}; rev:1;)'
            )
        else:
            port_opt = f" --dport {dst_port}" if (proto in ("tcp", "udp") and dst_port != "any") else ""
            ipt = f"iptables -I INPUT 1 -s {src_ip} -p {proto}{port_opt} -j DROP  # Block {predicted_class} ({mitre['technique_id']})"
            sur = (
                f'drop {proto} {src_ip} any -> $HOME_NET {sur_port} '
                f'(msg:"NIDPS {predicted_class.upper()} [{mitre["technique_id"]}]"; sid:{sid}; rev:1;)'
            )

        return {
            "action": mitre["ips_action"],
            "iptables": ipt,
            "suricata": sur,
            "mode": "ADVISORY_ONLY",
            "manual_approval_required": True,
        }

    def explain_flow(
        self,
        X_row,
        prediction: Dict[str, Any],
        role: str = "tier1",
        flow_meta: Optional[Dict[str, Any]] = None,
        row_vals_dict: Optional[Dict[str, float]] = None,
        X_mc_row=None,
    ) -> Dict[str, Any]:
        """Generate role-tailored XAI output for a single network flow."""
        role_norm = role.lower().strip()
        verdict = prediction["verdict"]
        pred_cls = prediction["predicted_class"]
        pred_cls_id = prediction["predicted_class_id"]
        mitre = MITRE_MAPPING.get(pred_cls, MITRE_MAPPING["behavioral-anomaly"])

        bin_shap = self._extract_binary_shap(X_row)
        grouped = self._group_shap(bin_shap)
        ips_rules = self._generate_ips_rules(pred_cls, flow_meta, verdict=verdict)

        if verdict == "KNOWN_ATTACK":
            confidence_pct = round(prediction["attack_probability"] * 100.0, 2)
        elif verdict == "BEHAVIORAL_ANOMALY":
            confidence_pct = None
        else:
            confidence_pct = round((1.0 - prediction["attack_probability"]) * 100.0, 2)

        if role_norm in ("tier1", "tier-1", "t1"):
            top3 = grouped[:3]
            bullets = [
                f"{g['category']} ({g['shap_impact']:+.3f}): {g['plain_english']}"
                for g in top3
            ]
            return {
                "soc_role": "Tier-1 SOC Analyst (Fast Triage)",
                "verdict": verdict,
                "predicted_class": pred_cls,
                "confidence_pct": confidence_pct,
                "anomaly_score": prediction["anomaly_score"],
                "severity": mitre["severity"] if verdict != "BENIGN" else "INFO",
                "behavioral_anomaly_flag": prediction["is_behavioral_anomaly"],
                "top_3_grouped_reasons": top3,
                "triage_summary": bullets,
                "recommended_ips_action": ips_rules["action"],
                "ips_action_mode": "ADVISORY_ONLY",
                "manual_approval_required": True,
            }

        # Detailed feature-level TreeSHAP for Tier-2 and Tier-3
        mc_target = X_mc_row if X_mc_row is not None else X_row
        if 1 <= pred_cls_id <= 4:
            mc_idx = pred_cls_id - 1
            mc_shap = self._extract_class_shap(mc_target, mc_idx)
        else:
            mc_shap = np.zeros(len(self.mc_feature_names), dtype=float)
        if row_vals_dict is not None:
            row_vals = row_vals_dict
        elif isinstance(X_row, pd.DataFrame):
            row_vals = X_row.iloc[0].to_dict()
        else:
            arr_1d = np.asarray(X_row).ravel()
            row_vals = dict(zip(self.feature_names, arr_1d))
        feat_attributions = sorted(
            [
                {
                    "feature": f,
                    "value": round(float(row_vals[f]), 5),
                    "binary_shap": round(float(b_s), 5),
                    "class_shap": round(float(c_s), 5),
                    "description": FEATURE_HUMAN_DESCRIPTIONS.get(f, f),
                }
                for f, b_s, c_s in zip(self.feature_names, bin_shap, mc_shap[:len(self.feature_names)])
            ],
            key=lambda x: abs(x["binary_shap"]),
            reverse=True,
        )

        # Counterfactual guidance tailored to verdict
        if verdict == "BENIGN":
            top_ben = next((x for x in feat_attributions if x["binary_shap"] < 0), feat_attributions[0])
            counterfactual = (
                f"Flow classified as Benign; primary benign-leaning driver is "
                f"`{top_ben['feature']}={top_ben['value']}` (SHAP={top_ben['binary_shap']:+.4f}). "
                f"No remediation required."
            )
        elif verdict == "BEHAVIORAL_ANOMALY":
            counterfactual = (
                f"Supervised LightGBM probability is low ({prediction['attack_probability']:.4f}), "
                f"but the benign-only Isolation Forest flagged an out-of-distribution behavioral anomaly "
                f"(score={prediction['anomaly_score']:.4f}). This is not proof of an attack; review manually."
            )
        elif pred_cls == "lateral-movement" and prediction.get("classification_source") == "LATERAL_RULE":
            top_pos = next((x for x in feat_attributions if x["binary_shap"] > 0), feat_attributions[0])
            counterfactual = (
                f"Known attack detected by Binary LightGBM (P={prediction['attack_probability']:.4f}, "
                f"top driver `{top_pos['feature']}={top_pos['value']}`) and routed to `lateral-movement` "
                f"via Stage 2A deterministic SMB/RPC/WinRM/AD service rule (T1021)."
            )
        else:
            top_pos = next((x for x in feat_attributions if x["binary_shap"] > 0), feat_attributions[0])
            counterfactual = (
                f"Primary attack driver is `{top_pos['feature']}={top_pos['value']}` "
                f"(SHAP={top_pos['binary_shap']:+.4f}). Establishing normal bidirectional handshake/payload "
                f"profile reducing `{top_pos['feature']}` contribution shifts verdict toward Benign."
            )

        tcp_flags_state = {
            k: int(row_vals.get(k, 0))
            for k in ("flag_syn", "flag_ack", "flag_fin", "flag_rst", "flag_psh", "flag_urg", "is_syn_only")
        }

        mc_attributions = sorted(
            [
                {
                    "feature": f,
                    "value": round(float(row_vals.get(f, 0.0)), 5),
                    "class_shap": round(float(c_s), 5),
                    "description": FEATURE_HUMAN_DESCRIPTIONS.get(f, f),
                }
                for f, c_s in zip(self.mc_feature_names, mc_shap)
            ],
            key=lambda x: abs(x["class_shap"]),
            reverse=True,
        )

        if role_norm in ("tier2", "tier-2", "t2"):
            return {
                "soc_role": "Tier-2 SOC Analyst (Incident Response)",
                "verdict": prediction["verdict"],
                "predicted_class": pred_cls,
                "class_probabilities": prediction["class_probabilities"],
                "isolation_forest_anomaly_score": prediction["anomaly_score"],
                "behavioral_anomaly_flag": prediction["is_behavioral_anomaly"],
                "mitre_attack": mitre,
                "tcp_flags_decomposed": tcp_flags_state,
                "grouped_shap": grouped,
                "top_10_feature_attributions": feat_attributions[:10],
                "multiclass_top_5_drivers": mc_attributions[:5],
                "counterfactual_insight": counterfactual,
                "ips_prevention_rules": ips_rules,
                "ips_action_mode": "ADVISORY_ONLY",
                "manual_approval_required": True,
            }

        # Tier-3 Threat Hunter / SOC Manager
        return {
            "soc_role": "Tier-3 Threat Hunter / SOC Manager",
            "verdict": prediction["verdict"],
            "predicted_class": pred_cls,
            "mitre_attack": mitre,
            "class_probabilities": prediction["class_probabilities"],
            "isolation_forest_anomaly_score": prediction["anomaly_score"],
            "behavioral_anomaly_flag": prediction["is_behavioral_anomaly"],
            "grouped_shap": grouped,
            "all_feature_attributions": feat_attributions,
            "multiclass_all_feature_attributions": mc_attributions,
            "ips_prevention_rules": ips_rules,
            "ips_action_mode": "ADVISORY_ONLY",
            "manual_approval_required": True,
            "governance_note": (
                "Recommended control: implement drift monitoring across rolling windows and route "
                "Isolation Forest anomalies to analyst review. This package does not run monitoring "
                "or confirm that an anomaly is a novel attack."
            ),
        }

    def compute_global_shap_summary(self, X_sample: pd.DataFrame) -> pd.DataFrame:
        """Compute global mean(|SHAP|) feature importance for Tier-3 & reporting."""
        vals = self.binary_explainer.shap_values(X_sample)
        if isinstance(vals, list):
            mat = np.asarray(vals[1])
        else:
            mat = np.asarray(vals)
            if mat.ndim == 3:
                mat = mat[:, :, 1]
        mean_abs = np.abs(mat).mean(axis=0)
        df = pd.DataFrame({
            "feature": self.feature_names,
            "mean_abs_shap": mean_abs,
            "description": [FEATURE_HUMAN_DESCRIPTIONS.get(f, f) for f in self.feature_names],
        }).sort_values("mean_abs_shap", ascending=False).reset_index(drop=True)
        return df
