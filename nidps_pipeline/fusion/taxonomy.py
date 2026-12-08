"""
Attack Taxonomy Normalization & Composite Risk Scoring for Layer 4 Decision Fusion.
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Optional

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from config import MITRE_MAPPING

HIGH_SEVERITY_BLOCKABLE_CLASSES = frozenset({
    "brute-force",
    "web-attack",
    "lateral-movement",
})

_SURICATA_KEYWORD_MAP = (
    (("lateral", "smb", "psexec", "wmi", "dcerpc", "pass-the-hash"), "lateral-movement"),
    (("brute", "ssh", "rdp", "ftp", "login", "credential", "auth"), "brute-force"),
    (("sql", "sqli", "xss", "http", "web", "cgi", "php", "uri", "rce", "exploit"), "web-attack"),
    (("scan", "nmap", "masscan", "recon", "sweep", "portscan"), "reconnaissance"),
    (("probe", "banner", "enum", "fingerprint", "info"), "service-probe"),
)

_SURICATA_SEVERITY_SCORE = {
    1: 90.0,
    2: 65.0,
    3: 40.0,
}


def map_suricata_to_canonical_class(suricata_alert: Optional[Dict[str, Any]]) -> str:
    """Map Suricata signature/category strings to canonical NIDPS classes."""
    if not suricata_alert:
        return "unclassified-known-attack"
    haystack = (
        f"{suricata_alert.get('signature', '')} "
        f"{suricata_alert.get('category', '')}"
    ).lower()
    for keywords, canonical_cls in _SURICATA_KEYWORD_MAP:
        if any(kw in haystack for kw in keywords):
            return canonical_cls
    return "unclassified-known-attack"


def get_mitre_metadata(canonical_class: str) -> Dict[str, Any]:
    """Return MITRE ATT&CK metadata aligned with `config.MITRE_MAPPING`."""
    return dict(
        MITRE_MAPPING.get(
            canonical_class,
            MITRE_MAPPING["unclassified-known-attack"],
        )
    )


def compute_composite_risk_score(
    ml_result: Dict[str, Any],
    suricata_alert: Optional[Dict[str, Any]],
    final_verdict: str,
) -> float:
    """
    Compute a deterministic, bounded (0.0 - 100.0) composite risk score combining
    calibrated ML confidence/anomaly and Suricata signature severity.
    """
    if final_verdict == "BENIGN":
        atk_prob = float(ml_result.get("attack_probability", 0.0) or 0.0)
        return round(min(15.0, max(0.0, atk_prob * 100.0)), 2)

    atk_prob = float(ml_result.get("attack_probability", 0.0) or 0.0)
    anom_score = float(ml_result.get("anomaly_score", 0.0) or 0.0)
    ml_verdict = ml_result.get("verdict", "BENIGN")

    if ml_verdict == "KNOWN_ATTACK":
        ml_score = min(100.0, max(50.0, atk_prob * 100.0))
    elif ml_verdict == "BEHAVIORAL_ANOMALY":
        ml_score = min(80.0, max(45.0, 50.0 + anom_score * 25.0))
    else:
        ml_score = min(40.0, max(0.0, atk_prob * 100.0))

    if suricata_alert is None:
        return round(ml_score, 2)

    sev = int(suricata_alert.get("severity", 3) or 3)
    sur_score = _SURICATA_SEVERITY_SCORE.get(sev, 40.0)

    if final_verdict in ("CONFIRMED_BLOCKED_ATTACK", "DUAL_CONFIRMED_ATTACK"):
        combined = min(100.0, max(ml_score, sur_score) + 10.0)
    elif final_verdict in ("ML_ENFORCED_BLOCK", "ML_ENFORCED_ALERT"):
        combined = max(ml_score, 75.0)
    elif final_verdict in ("PAYLOAD_SIGNATURE_ALERT", "SIGNATURE_BLOCKED_ONLY"):
        combined = sur_score
    else:
        combined = 0.6 * ml_score + 0.4 * sur_score

    return round(min(100.0, max(0.0, combined)), 2)
