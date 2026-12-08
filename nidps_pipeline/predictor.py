"""
Portable Research NIDPS Inference Pipeline (Advisory Only).

Usage anywhere in FastAPI, Streamlit, Flask, SIEM connectors, or CLI:
    from nidps_pipeline.predictor import NIDPSPipeline

    pipe = NIDPSPipeline()
    result = pipe.predict_flow(raw_flow_dict)
    explanation = pipe.explain_flow(raw_flow_dict, role="tier1")  # or "tier2", "tier3"
"""
import json
import math
import sys
import threading
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

_PIPELINE_DIR = str(Path(__file__).resolve().parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

import joblib
import numpy as np
import pandas as pd
import sklearn

from config import (
    ATTACK_CLASS_IDS,
    ATTACK_CLASS_NAMES,
    ATTACK_ML_CLASS_IDS,
    ATTACK_ML_CLASS_NAMES,
    AUTH_REMOTE_PORTS,
    CLASS_NAMES,
    MAIL_CACHE_DB_PORTS,
    MITRE_MAPPING,
    MODELS_DIR,
    MODEL_SKLEARN_VERSION,
    MULTICLASS_SERVICE_FEATURES,
    MULTICLASS_WINDOW_FEATURES,
    OPERATIONAL_FEATURES,
    OPERATIONAL_MULTICLASS_FEATURES,
    SMB_LATERAL_PORTS,
    WEB_SERVICE_PORTS,
)
from xai_engine import RoleAwareXAIEngine


PORT_CAT_MAP = {"well_known": 0, "well-known": 0, "registered": 1, "ephemeral": 2, "dynamic": 2}
DUR_CLASS_MAP = {"instant": 0, "short": 1, "medium": 2, "long": 3}
REQUIRED_FLOW_FIELDS = ("duration_s", "bytes", "packets")


def _validate_sklearn_version(version: str) -> None:
    if version != MODEL_SKLEARN_VERSION:
        raise RuntimeError(
            f"Model artifacts require scikit-learn {MODEL_SKLEARN_VERSION}; "
            f"the active runtime has {version}. "
            "Use the project environment and install its pinned requirements."
        )


def _numeric_series(df: pd.DataFrame, name: str, default: float) -> pd.Series:
    if name not in df.columns:
        return pd.Series(default, index=df.index, dtype=np.float64)

    raw = df[name]
    numeric = pd.to_numeric(raw, errors="coerce")
    invalid = numeric.isna() & raw.notna()
    if invalid.any():
        row = invalid[invalid].index[0]
        raise ValueError(f"{name} must contain numeric values; invalid value at row {row!r}.")

    values = numeric.to_numpy(dtype=np.float64, na_value=np.nan)
    if np.isinf(values).any():
        raise ValueError(f"{name} must contain finite values.")
    return numeric.fillna(default).astype(np.float64)


def _validate_range(name: str, values: Union[pd.Series, float], minimum: float, maximum: float) -> None:
    array = np.asarray(values, dtype=np.float64)
    if ((array < minimum) | (array > maximum)).any():
        raise ValueError(f"{name} must be between {minimum:g} and {maximum:g}.")


def _validate_discrete(name: str, values: Union[pd.Series, float], allowed: Tuple[int, ...]) -> None:
    array = np.asarray(values, dtype=np.float64)
    if not np.isin(array, allowed).all():
        raise ValueError(f"{name} must be one of {allowed}.")


def preprocess_raw_flows(df: pd.DataFrame, align_training_bins: bool = True) -> pd.DataFrame:
    """
    Transform raw NetFlow DataFrame into leak-free, defect-remediated feature matrix.
    Handles VARCHAR bytes/packets, recomputes safe rates, derives behavioral ratios,
    and optionally aligns numeric quantization bins with data_extractor.py.
    """
    if not df.columns.is_unique:
        raise ValueError("Flow batch contains duplicate column names.")
    if len(df) == 0:
        raise ValueError("Flow batch must contain at least one row.")
    for field in REQUIRED_FLOW_FIELDS:
        if field not in df.columns:
            raise ValueError(f"Flow batch is missing required field {field!r}.")
        missing = df[field].isna()
        if missing.any():
            row = missing[missing].index[0]
            raise ValueError(f"Required field {field!r} is missing at row {row!r}.")
    out = df.copy()

    # Numeric casting & safe defaults
    duration_s = _numeric_series(out, "duration_s", 0.0)
    bytes_col = _numeric_series(out, "bytes", 0.0)
    raw_packets = _numeric_series(out, "packets", 1.0)
    _validate_range("duration_s", duration_s, 0.0, float(np.finfo(np.float32).max))
    _validate_range("bytes", bytes_col, 0.0, float(np.iinfo(np.int64).max))
    _validate_range("packets", raw_packets, 0.0, float(np.iinfo(np.int64).max))

    numeric_defaults = {
        "tos": 0.0,
        "proto_tcp": 0.0,
        "proto_udp": 0.0,
        "proto_icmp": 0.0,
        "flag_syn": 0.0,
        "flag_ack": 0.0,
        "flag_fin": 0.0,
        "flag_rst": 0.0,
        "flag_psh": 0.0,
        "flag_urg": 0.0,
        "is_encrypted_port": 0.0,
        "src_port": 0.0,
    }
    for col, default in numeric_defaults.items():
        out[col] = _numeric_series(out, col, default)

    _validate_range("tos", out["tos"], 0.0, 255.0)
    _validate_range("src_port", out["src_port"], 0.0, 65535.0)
    for col in (
        "proto_tcp", "proto_udp", "proto_icmp", "flag_syn", "flag_ack",
        "flag_fin", "flag_rst", "flag_psh", "flag_urg", "is_encrypted_port",
    ):
        _validate_discrete(col, out[col], (0, 1))

    for col in [
        "tos", "proto_tcp", "proto_udp", "proto_icmp",
        "flag_syn", "flag_ack", "flag_fin", "flag_rst", "flag_psh", "flag_urg",
        "is_encrypted_port", "src_port",
    ]:
        out[col] = out[col].astype(np.float64)

    if "flag_count" not in out.columns:
        out["flag_count"] = (
            out["flag_syn"] + out["flag_ack"] + out["flag_fin"]
            + out["flag_rst"] + out["flag_psh"] + out["flag_urg"]
        ).astype(np.int64)
    else:
        out["flag_count"] = _numeric_series(out, "flag_count", 0.0)

    if "is_syn_only" not in out.columns:
        out["is_syn_only"] = ((out["flag_syn"] == 1) & (out["flag_count"] == 1)).astype(np.int8)
    else:
        out["is_syn_only"] = _numeric_series(out, "is_syn_only", 0.0)
    _validate_range("flag_count", out["flag_count"], 0.0, 6.0)
    _validate_discrete("flag_count", out["flag_count"], tuple(range(7)))
    _validate_discrete("is_syn_only", out["is_syn_only"], (0, 1))

    if align_training_bins:
        duration_s = np.where(
            duration_s <= 0.0,
            0.0,
            np.where(duration_s <= 2.0, np.round(duration_s, 2), np.round(duration_s, 0)),
        )
        bytes_col = np.where(
            bytes_col <= 512.0,
            np.round(bytes_col, 0),
            np.round(np.power(10.0, np.round(np.log10(bytes_col + 1.0), 2)), 0),
        )
        raw_packets_q = np.where(
            raw_packets <= 12.0,
            np.round(raw_packets, 0),
            np.round(np.power(10.0, np.round(np.log10(raw_packets + 1.0), 2)), 0),
        )
        sp_vals = np.asarray(out["src_port"], dtype=np.int64)
        out["src_port"] = np.where(sp_vals < 1024, sp_vals, (sp_vals // 512) * 512)
    else:
        raw_packets_q = raw_packets

    safe_packets = np.maximum(raw_packets_q, 1.0)
    safe_dur = np.maximum(duration_s, 0.001)
    bps = bytes_col / safe_dur
    pps = safe_packets / safe_dur
    bpp = bytes_col / safe_packets

    out["duration_s"] = duration_s
    out["bytes"] = bytes_col
    out["packets"] = raw_packets_q
    out["bytes_per_sec"] = bps
    out["packets_per_sec"] = pps
    out["bytes_per_packet"] = bpp

    out["log_bytes"] = np.log10(bytes_col + 1.0)
    out["log_packets"] = np.log10(safe_packets + 1.0)
    out["log_duration"] = np.log10(np.maximum(duration_s, 0.0) + 1.0)
    out["log_bytes_per_sec"] = np.log10(np.maximum(bps, 0.0) + 1.0)
    out["log_packets_per_sec"] = np.log10(np.maximum(pps, 0.0) + 1.0)

    out["syn_ack_ratio"] = out["flag_syn"] / (out["flag_ack"] + 1.0)
    out["rst_flag_ratio"] = out["flag_rst"] / (out["flag_count"] + 1.0)
    out["psh_flag_ratio"] = out["flag_psh"] / (out["flag_count"] + 1.0)
    out["is_zero_duration"] = (duration_s <= 0.0).astype(np.int8)
    out["is_single_packet"] = (raw_packets == 1).astype(np.int8)

    if "src_port_cat_id" not in out.columns:
        if "src_port_category" in out.columns:
            out["src_port_cat_id"] = out["src_port_category"].map(PORT_CAT_MAP).fillna(3).astype(int)
        else:
            sp = out["src_port"]
            out["src_port_cat_id"] = np.where(sp < 1024, 0, np.where(sp < 49152, 1, 2))

    if "dst_port_cat_id" not in out.columns:
        if "dst_port_category" in out.columns:
            out["dst_port_cat_id"] = out["dst_port_category"].map(PORT_CAT_MAP).fillna(3).astype(int)
        elif "dst_port" in out.columns:
            dp = _numeric_series(out, "dst_port", 0.0)
            _validate_range("dst_port", dp, 0.0, 65535.0)
            out["dst_port_cat_id"] = np.where(dp < 1024, 0, np.where(dp < 49152, 1, 2))
        else:
            out["dst_port_cat_id"] = 3

    if "duration_class_id" not in out.columns:
        if "flow_duration_class" in out.columns:
            out["duration_class_id"] = out["flow_duration_class"].map(DUR_CLASS_MAP).fillna(4).astype(int)
        else:
            out["duration_class_id"] = np.where(
                duration_s <= 0.0, 0, np.where(duration_s < 1.0, 1, np.where(duration_s < 10.0, 2, 3))
            )
    for col, allowed in (
        ("src_port_cat_id", (0, 1, 2, 3)),
        ("dst_port_cat_id", (0, 1, 2, 3)),
        ("duration_class_id", (0, 1, 2, 3, 4)),
    ):
        out[col] = _numeric_series(out, col, 0.0)
        _validate_discrete(col, out[col], allowed)

    # 4 broad IANA service-group flags for 5-class Model 1B
    if "dst_port" in out.columns:
        dp_num = pd.to_numeric(out["dst_port"], errors="coerce").fillna(-1).astype(np.int64)
    else:
        dp_num = pd.Series(-1, index=out.index, dtype=np.int64)
    service_port_sets = (
        ("is_auth_remote_port", AUTH_REMOTE_PORTS),
        ("is_web_port", WEB_SERVICE_PORTS),
        ("is_mail_cache_db_port", MAIL_CACHE_DB_PORTS),
        ("is_smb_lateral_port", SMB_LATERAL_PORTS),
    )
    for col, port_set in service_port_sets:
        if col in out.columns:
            out[col] = _numeric_series(out, col, 0.0)
            _validate_discrete(col, out[col], (0, 1))
        else:
            out[col] = dp_num.isin(port_set).astype(np.float64)

    # 8 causal 60s host-window behavioral features (preserve if provided, else single-flow defaults)
    window_defaults = {
        "src_flows_60s": 1.0,
        "src_unique_dst_ports_60s": 1.0,
        "src_unique_dst_ips_60s": 1.0,
        "src_port_diversity_ratio_60s": 1.0,
        "src_same_dport_flows_60s": 1.0,
        "src_dst_pair_flows_60s": 1.0,
        "src_bytes_std_60s": 0.0,
    }
    for col, default in window_defaults.items():
        out[col] = _numeric_series(out, col, default)
    if "src_syn_only_ratio_60s" in out.columns:
        out["src_syn_only_ratio_60s"] = _numeric_series(out, "src_syn_only_ratio_60s", 0.0)
    else:
        out["src_syn_only_ratio_60s"] = out["is_syn_only"].astype(np.float64)

    return out


def _to_float(val: Any, default: float = 0.0) -> float:
    if val is None or val is pd.NA:
        return default
    try:
        f = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Expected a numeric flow value, received {val!r}.") from exc
    if math.isnan(f):
        return default
    if not math.isfinite(f):
        raise ValueError(f"Flow values must be finite, received {val!r}.")
    return f


def preprocess_single_flow(
    flow: Dict[str, Any],
    op_features: List[str] = OPERATIONAL_FEATURES,
    align_training_bins: bool = True,
) -> Tuple[Dict[str, float], np.ndarray]:
    """
    Ultra-fast scalar single-flow preprocessor (zero pandas DataFrame overhead),
    producing values identical to preprocess_raw_flows().
    """
    for field in REQUIRED_FLOW_FIELDS:
        if field not in flow or flow[field] is None or flow[field] is pd.NA:
            raise ValueError(f"Flow is missing required field {field!r}.")
        try:
            required_value = float(flow[field])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Required field {field!r} must be numeric.") from exc
        if not math.isfinite(required_value):
            raise ValueError(f"Required field {field!r} must be finite.")

    duration_s = _to_float(flow.get("duration_s", 0.0), 0.0)
    bytes_val = _to_float(flow.get("bytes", 0.0), 0.0)
    raw_packets = _to_float(flow.get("packets", 1.0), 1.0)
    _validate_range("duration_s", duration_s, 0.0, float(np.finfo(np.float32).max))
    _validate_range("bytes", bytes_val, 0.0, float(np.iinfo(np.int64).max))
    _validate_range("packets", raw_packets, 0.0, float(np.iinfo(np.int64).max))

    tos = _to_float(flow.get("tos", 0.0), 0.0)
    proto_tcp = _to_float(flow.get("proto_tcp", 0.0), 0.0)
    proto_udp = _to_float(flow.get("proto_udp", 0.0), 0.0)
    proto_icmp = _to_float(flow.get("proto_icmp", 0.0), 0.0)
    flag_syn = _to_float(flow.get("flag_syn", 0.0), 0.0)
    flag_ack = _to_float(flow.get("flag_ack", 0.0), 0.0)
    flag_fin = _to_float(flow.get("flag_fin", 0.0), 0.0)
    flag_rst = _to_float(flow.get("flag_rst", 0.0), 0.0)
    flag_psh = _to_float(flow.get("flag_psh", 0.0), 0.0)
    flag_urg = _to_float(flow.get("flag_urg", 0.0), 0.0)
    is_enc = _to_float(flow.get("is_encrypted_port", 0.0), 0.0)
    src_port = _to_float(flow.get("src_port", 0.0), 0.0)
    _validate_range("tos", tos, 0.0, 255.0)
    _validate_range("src_port", src_port, 0.0, 65535.0)
    for name, value in (
        ("proto_tcp", proto_tcp), ("proto_udp", proto_udp), ("proto_icmp", proto_icmp),
        ("flag_syn", flag_syn), ("flag_ack", flag_ack), ("flag_fin", flag_fin),
        ("flag_rst", flag_rst), ("flag_psh", flag_psh), ("flag_urg", flag_urg),
        ("is_encrypted_port", is_enc),
    ):
        _validate_discrete(name, value, (0, 1))

    if "flag_count" in flow and flow["flag_count"] is not None:
        flag_count = _to_float(flow["flag_count"], 0.0)
    else:
        flag_count = float(int(flag_syn + flag_ack + flag_fin + flag_rst + flag_psh + flag_urg))

    if "is_syn_only" in flow and flow["is_syn_only"] is not None:
        is_syn_only = _to_float(flow["is_syn_only"], 0.0)
    else:
        is_syn_only = 1.0 if (flag_syn == 1.0 and flag_count == 1.0) else 0.0

    if align_training_bins:
        if duration_s <= 0.0:
            duration_s = 0.0
        elif duration_s <= 2.0:
            duration_s = round(duration_s, 2)
        else:
            duration_s = round(duration_s, 0)

        if bytes_val <= 512.0:
            bytes_val = round(bytes_val, 0)
        else:
            bytes_val = round(10.0 ** round(math.log10(bytes_val + 1.0), 2), 0)

        if raw_packets <= 12.0:
            packets_q = round(raw_packets, 0)
        else:
            packets_q = round(10.0 ** round(math.log10(raw_packets + 1.0), 2), 0)

        sp_int = int(src_port)
        src_port = float(sp_int if sp_int < 1024 else (sp_int // 512) * 512)
    else:
        packets_q = raw_packets

    safe_packets = max(packets_q, 1.0)
    safe_dur = max(duration_s, 0.001)
    bps = bytes_val / safe_dur
    pps = safe_packets / safe_dur
    bpp = bytes_val / safe_packets

    if "src_port_cat_id" in flow and flow["src_port_cat_id"] is not None:
        src_port_cat_id = float(_to_float(flow["src_port_cat_id"], 3.0))
    elif "src_port_category" in flow and flow["src_port_category"] is not None:
        src_port_cat_id = float(PORT_CAT_MAP.get(str(flow["src_port_category"]), 3))
    else:
        src_port_cat_id = 0.0 if src_port < 1024.0 else (1.0 if src_port < 49152.0 else 2.0)

    if "dst_port_cat_id" in flow and flow["dst_port_cat_id"] is not None:
        dst_port_cat_id = float(_to_float(flow["dst_port_cat_id"], 3.0))
    elif "dst_port_category" in flow and flow["dst_port_category"] is not None:
        dst_port_cat_id = float(PORT_CAT_MAP.get(str(flow["dst_port_category"]), 3))
    elif "dst_port" in flow and flow["dst_port"] is not None:
        dp = _to_float(flow["dst_port"], 0.0)
        _validate_range("dst_port", dp, 0.0, 65535.0)
        dst_port_cat_id = 0.0 if dp < 1024.0 else (1.0 if dp < 49152.0 else 2.0)
    else:
        dst_port_cat_id = 3.0

    if "duration_class_id" in flow and flow["duration_class_id"] is not None:
        duration_class_id = float(_to_float(flow["duration_class_id"], 4.0))
    elif "flow_duration_class" in flow and flow["flow_duration_class"] is not None:
        duration_class_id = float(DUR_CLASS_MAP.get(str(flow["flow_duration_class"]), 4))
    else:
        duration_class_id = 0.0 if duration_s <= 0.0 else (1.0 if duration_s < 1.0 else (2.0 if duration_s < 10.0 else 3.0))
    _validate_range("flag_count", flag_count, 0.0, 6.0)
    _validate_discrete("flag_count", flag_count, tuple(range(7)))
    _validate_discrete("is_syn_only", is_syn_only, (0, 1))
    _validate_discrete("src_port_cat_id", src_port_cat_id, (0, 1, 2, 3))
    _validate_discrete("dst_port_cat_id", dst_port_cat_id, (0, 1, 2, 3))
    _validate_discrete("duration_class_id", duration_class_id, (0, 1, 2, 3, 4))

    # 4 broad IANA service-group flags for 5-class Model 1B
    dp_int = -1
    if "dst_port" in flow and flow["dst_port"] is not None:
        try:
            dp_f = float(flow["dst_port"])
            if math.isfinite(dp_f) and 0.0 <= dp_f <= 65535.0:
                dp_int = int(dp_f)
        except (TypeError, ValueError):
            dp_int = -1

    is_auth_remote_port = _to_float(flow["is_auth_remote_port"], 0.0) if ("is_auth_remote_port" in flow and flow["is_auth_remote_port"] is not None) else (1.0 if dp_int in AUTH_REMOTE_PORTS else 0.0)
    is_web_port = _to_float(flow["is_web_port"], 0.0) if ("is_web_port" in flow and flow["is_web_port"] is not None) else (1.0 if dp_int in WEB_SERVICE_PORTS else 0.0)
    is_mail_cache_db_port = _to_float(flow["is_mail_cache_db_port"], 0.0) if ("is_mail_cache_db_port" in flow and flow["is_mail_cache_db_port"] is not None) else (1.0 if dp_int in MAIL_CACHE_DB_PORTS else 0.0)
    is_smb_lateral_port = _to_float(flow["is_smb_lateral_port"], 0.0) if ("is_smb_lateral_port" in flow and flow["is_smb_lateral_port"] is not None) else (1.0 if dp_int in SMB_LATERAL_PORTS else 0.0)
    for name, value in (
        ("is_auth_remote_port", is_auth_remote_port),
        ("is_web_port", is_web_port),
        ("is_mail_cache_db_port", is_mail_cache_db_port),
        ("is_smb_lateral_port", is_smb_lateral_port),
    ):
        _validate_discrete(name, value, (0, 1))

    src_flows_60s = _to_float(flow.get("src_flows_60s", 1.0), 1.0)
    src_unique_dst_ports_60s = _to_float(flow.get("src_unique_dst_ports_60s", 1.0), 1.0)
    src_unique_dst_ips_60s = _to_float(flow.get("src_unique_dst_ips_60s", 1.0), 1.0)
    src_port_diversity_ratio_60s = _to_float(flow.get("src_port_diversity_ratio_60s", 1.0), 1.0)
    src_same_dport_flows_60s = _to_float(flow.get("src_same_dport_flows_60s", 1.0), 1.0)
    src_dst_pair_flows_60s = _to_float(flow.get("src_dst_pair_flows_60s", 1.0), 1.0)
    src_syn_only_ratio_60s = _to_float(flow["src_syn_only_ratio_60s"], float(is_syn_only)) if ("src_syn_only_ratio_60s" in flow and flow["src_syn_only_ratio_60s"] is not None) else float(is_syn_only)
    src_bytes_std_60s = _to_float(flow.get("src_bytes_std_60s", 0.0), 0.0)

    d: Dict[str, float] = {
        "duration_s": duration_s,
        "bytes": bytes_val,
        "packets": packets_q,
        "bytes_per_sec": bps,
        "packets_per_sec": pps,
        "bytes_per_packet": bpp,
        "tos": tos,
        "proto_tcp": proto_tcp,
        "proto_udp": proto_udp,
        "proto_icmp": proto_icmp,
        "flag_syn": flag_syn,
        "flag_ack": flag_ack,
        "flag_fin": flag_fin,
        "flag_rst": flag_rst,
        "flag_psh": flag_psh,
        "flag_urg": flag_urg,
        "flag_count": flag_count,
        "is_syn_only": is_syn_only,
        "is_encrypted_port": is_enc,
        "log_bytes": math.log10(bytes_val + 1.0),
        "log_packets": math.log10(safe_packets + 1.0),
        "log_duration": math.log10(max(duration_s, 0.0) + 1.0),
        "log_bytes_per_sec": math.log10(max(bps, 0.0) + 1.0),
        "log_packets_per_sec": math.log10(max(pps, 0.0) + 1.0),
        "syn_ack_ratio": flag_syn / (flag_ack + 1.0),
        "rst_flag_ratio": flag_rst / (flag_count + 1.0),
        "psh_flag_ratio": flag_psh / (flag_count + 1.0),
        "is_zero_duration": 1.0 if duration_s <= 0.0 else 0.0,
        "is_single_packet": 1.0 if raw_packets == 1.0 else 0.0,
        "src_port": src_port,
        "src_port_cat_id": src_port_cat_id,
        "dst_port_cat_id": dst_port_cat_id,
        "duration_class_id": duration_class_id,
        "src_flows_60s": src_flows_60s,
        "src_unique_dst_ports_60s": src_unique_dst_ports_60s,
        "src_unique_dst_ips_60s": src_unique_dst_ips_60s,
        "src_port_diversity_ratio_60s": src_port_diversity_ratio_60s,
        "src_same_dport_flows_60s": src_same_dport_flows_60s,
        "src_dst_pair_flows_60s": src_dst_pair_flows_60s,
        "src_syn_only_ratio_60s": src_syn_only_ratio_60s,
        "src_bytes_std_60s": src_bytes_std_60s,
        "is_auth_remote_port": is_auth_remote_port,
        "is_web_port": is_web_port,
        "is_mail_cache_db_port": is_mail_cache_db_port,
        "is_smb_lateral_port": is_smb_lateral_port,
    }
    X_op = np.array([[d[f] for f in op_features]], dtype=np.float32)
    return d, X_op


class SlidingWindowTracker:
    """Strictly causal in-memory sliding-window tracker for live streaming NetFlow features."""

    def __init__(self, window_seconds: float = 60.0, max_hosts: int = 50_000):
        if window_seconds <= 0.0:
            raise ValueError("window_seconds must be positive.")
        if max_hosts < 1:
            raise ValueError("max_hosts must be at least 1.")
        self.window_seconds = float(window_seconds)
        self.max_hosts = int(max_hosts)
        self._hosts: "OrderedDict[str, deque]" = OrderedDict()
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._hosts.clear()

    def record_and_compute(
        self,
        flow: Dict[str, Any],
        timestamp: Optional[float] = None,
    ) -> Dict[str, float]:
        ts = time.time() if timestamp is None else float(timestamp)
        src_ip = str(flow.get("src_ip") or "unknown")
        dst_ip = str(flow.get("dst_ip") or "unknown")
        dp_val = -1
        if "dst_port" in flow and flow["dst_port"] is not None:
            try:
                dp_f = float(flow["dst_port"])
                if math.isfinite(dp_f) and 0.0 <= dp_f <= 65535.0:
                    dp_val = int(dp_f)
            except (TypeError, ValueError):
                dp_val = -1
        bytes_val = _to_float(flow.get("bytes", 0.0), 0.0)
        if "is_syn_only" in flow and flow["is_syn_only"] is not None:
            is_syn_only = 1.0 if _to_float(flow["is_syn_only"], 0.0) == 1.0 else 0.0
        else:
            f_syn = _to_float(flow.get("flag_syn", 0.0), 0.0)
            f_cnt = _to_float(
                flow.get(
                    "flag_count",
                    f_syn
                    + _to_float(flow.get("flag_ack", 0.0), 0.0)
                    + _to_float(flow.get("flag_fin", 0.0), 0.0)
                    + _to_float(flow.get("flag_rst", 0.0), 0.0)
                    + _to_float(flow.get("flag_psh", 0.0), 0.0)
                    + _to_float(flow.get("flag_urg", 0.0), 0.0),
                ),
                0.0,
            )
            is_syn_only = 1.0 if (f_syn == 1.0 and f_cnt == 1.0) else 0.0

        with self._lock:
            dq = self._hosts.get(src_ip)
            if dq is None:
                dq = deque()
                self._hosts[src_ip] = dq
            else:
                self._hosts.move_to_end(src_ip)

            dq.append((ts, dst_ip, dp_val, bytes_val, is_syn_only))
            max_ts = max(entry[0] for entry in dq)
            evict_before = max_ts - self.window_seconds
            while dq and dq[0][0] < evict_before:
                dq.popleft()
            if any(entry[0] < evict_before for entry in dq):
                dq = deque(entry for entry in dq if entry[0] >= evict_before)
                self._hosts[src_ip] = dq

            while len(self._hosts) > self.max_hosts:
                self._hosts.popitem(last=False)

            cutoff = ts - self.window_seconds
            window_entries = [entry for entry in dq if cutoff <= entry[0] <= ts]

        n_flows = float(len(window_entries))
        unique_dports = {entry[2] for entry in window_entries}
        unique_dips = {entry[1] for entry in window_entries}
        same_dport = float(sum(1 for entry in window_entries if entry[2] == dp_val))
        same_dip = float(sum(1 for entry in window_entries if entry[1] == dst_ip))
        syn_ratio = sum(entry[4] for entry in window_entries) / n_flows
        mean_b = sum(entry[3] for entry in window_entries) / n_flows
        var_b = max(0.0, sum((entry[3] - mean_b) ** 2 for entry in window_entries) / n_flows)

        return {
            "src_flows_60s": n_flows,
            "src_unique_dst_ports_60s": float(len(unique_dports)),
            "src_unique_dst_ips_60s": float(len(unique_dips)),
            "src_port_diversity_ratio_60s": min(1.0, float(len(unique_dports)) / max(n_flows, 1.0)),
            "src_same_dport_flows_60s": same_dport,
            "src_dst_pair_flows_60s": same_dip,
            "src_syn_only_ratio_60s": syn_ratio,
            "src_bytes_std_60s": math.sqrt(var_b),
        }


class NIDPSPipeline:
    """Unified Hybrid ML-NIDPS (LightGBM + Benign-Only Isolation Forest + Role-Aware TreeSHAP)."""

    def __init__(
        self,
        models_dir: Union[str, Path] = MODELS_DIR,
        enable_xai: bool = True,
        enable_window_state: bool = False,
        window_seconds: float = 60.0,
    ):
        self.models_dir = Path(models_dir)
        _validate_sklearn_version(sklearn.__version__)
        self.thresholds = json.loads((self.models_dir / "pipeline_thresholds.json").read_text(encoding="utf-8"))
        if self.thresholds.get("scikit_learn_version") != MODEL_SKLEARN_VERSION:
            raise RuntimeError(
                "The saved model thresholds do not declare the expected "
                f"scikit-learn version {MODEL_SKLEARN_VERSION}."
            )
        self.lgbm_binary = joblib.load(self.models_dir / "lgbm_binary_operational.joblib")
        self.lgbm_multiclass = joblib.load(self.models_dir / "lgbm_multiclass_operational.joblib")
        self.isoforest = joblib.load(self.models_dir / "isoforest_benign_only.joblib")
        self.iso_scaler = joblib.load(self.models_dir / "isoforest_scaler.joblib")

        self.op_features = self.thresholds["operational_features"]
        self.mc_features = self.thresholds.get("multiclass_features", OPERATIONAL_MULTICLASS_FEATURES)
        self.mc_attack_classes = list(self.thresholds.get("multiclass_attack_classes", ATTACK_ML_CLASS_IDS))
        self.lateral_rule_enabled = bool(self.thresholds.get("lateral_movement_rule_enabled", True))
        self.mc_temperature = float(self.thresholds.get("multiclass_temperature", 1.0))
        self.mc_multipliers = np.asarray(
            self.thresholds.get("multiclass_class_multipliers", [1.0] * len(self.mc_attack_classes)),
            dtype=np.float64,
        )
        self.mc_conf_thresh = float(self.thresholds.get("multiclass_confidence_threshold", 0.0))
        self.iso_features = self.thresholds["isoforest_features"]
        self.bin_thresh = float(self.thresholds["lgbm_binary_operational_threshold"])
        self.iso_opt_thresh = float(self.thresholds["isoforest_optimal_threshold"])
        self.iso_behavioral_anomaly_thresh = float(
            self.thresholds["isoforest_behavioral_anomaly_threshold"]
        )

        self._validate_artifact_contract()
        self.xai = (
            RoleAwareXAIEngine(
                self.lgbm_binary,
                self.lgbm_multiclass,
                self.op_features,
                mc_feature_names=self.mc_features,
            )
            if enable_xai
            else None
        )
        self.enable_window_state = bool(enable_window_state)
        self.window_tracker = SlidingWindowTracker(window_seconds=window_seconds)
        self._bin_booster = getattr(self.lgbm_binary, "booster_", None)
        self._mc_booster = getattr(self.lgbm_multiclass, "booster_", None)
        self._init_fast_isoforest()

    def _validate_artifact_contract(self) -> None:
        expected_contracts = (
            (self.lgbm_binary, self.op_features, [0, 1], "binary LightGBM"),
            (self.lgbm_multiclass, self.mc_features, self.mc_attack_classes, "multiclass LightGBM"),
        )
        for model, features, classes, name in expected_contracts:
            feature_names = getattr(model, "feature_names_in_", None)
            if feature_names is None or list(map(str, feature_names)) != features:
                raise RuntimeError(f"{name} feature schema does not match pipeline_thresholds.json.")
            actual_classes = getattr(model, "classes_", None)
            if actual_classes is None or list(map(int, actual_classes)) != classes:
                raise RuntimeError(f"{name} class order does not match the inference contract.")

        for name, threshold in (
            ("binary", self.bin_thresh),
            ("isolation-forest optimal", self.iso_opt_thresh),
        ):
            if not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
                raise RuntimeError(f"The configured {name} threshold must be finite and in [0, 1].")
        if (
            not math.isfinite(self.iso_behavioral_anomaly_thresh)
            or self.iso_behavioral_anomaly_thresh < 0.0
        ):
            raise RuntimeError(
                "The configured isolation-forest behavioral-anomaly threshold "
                "must be finite and non-negative."
            )

        scaler_features = getattr(self.iso_scaler, "feature_names_out", None)
        expected_iso_features = len(scaler_features) if scaler_features is not None else len(self.iso_features)
        if int(getattr(self.isoforest, "n_features_in_", -1)) != expected_iso_features:
            raise RuntimeError("Isolation Forest dimensions do not match the configured feature transformer.")

    @staticmethod
    def _avg_path_len_scalar(n: int) -> float:
        if n <= 1:
            return 0.0
        if n == 2:
            return 1.0
        return 2.0 * (math.log(n - 1.0) + 0.57721566490153286) - 2.0 * (n - 1.0) / n

    def _init_fast_isoforest(self):
        self._iso_max_samples = int(self.isoforest.max_samples_)
        self._iso_c_norm = self._avg_path_len_scalar(self._iso_max_samples)
        # Precompute c(n_node_samples) lookup table up to max_samples for exact O(depth) scoring
        self._iso_c_lut = [self._avg_path_len_scalar(i) for i in range(self._iso_max_samples + 2)]
        self._iso_trees = []
        for est, feat_idx in zip(self.isoforest.estimators_, self.isoforest.estimators_features_):
            tr = est.tree_
            self._iso_trees.append((
                tr.children_left.tolist(),
                tr.children_right.tolist(),
                tr.feature.tolist(),
                tr.threshold.tolist(),
                tr.n_node_samples.tolist(),
                feat_idx.tolist(),
            ))

    def _fast_iso_score_single(self, x_iso: np.ndarray) -> float:
        """Exact scalar equivalent to -self.isoforest.score_samples(x_iso)[0] in <0.5 ms."""
        x = x_iso[0].tolist()
        c_lut = self._iso_c_lut
        total_depth = 0.0
        for cl, cr, ft, th, ns, fidx in self._iso_trees:
            node = 0
            depth = 0
            while cl[node] != -1:
                if x[fidx[ft[node]]] <= th[node]:
                    node = cl[node]
                else:
                    node = cr[node]
                depth += 1
            n_leaf = ns[node]
            adj = c_lut[n_leaf] if n_leaf < len(c_lut) else self._avg_path_len_scalar(n_leaf)
            total_depth += depth + adj
        mean_depth = total_depth / len(self._iso_trees)
        return 2.0 ** (-mean_depth / self._iso_c_norm)

    def _transform_iso_input(self, proc: pd.DataFrame) -> np.ndarray:
        if hasattr(self.iso_scaler, "feature_names_out"):
            return self.iso_scaler.transform(proc)
        return self.iso_scaler.transform(proc[self.iso_features].astype(np.float32).values)

    def _transform_iso_single(self, row_dict: Dict[str, float]) -> np.ndarray:
        if hasattr(self.iso_scaler, "transform_single"):
            return self.iso_scaler.transform_single(row_dict)
        arr = np.array([[row_dict[f] for f in self.iso_features]], dtype=np.float32)
        return self.iso_scaler.transform(arr)

    def _apply_mc_decision_batch(self, raw_probs: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        p = np.clip(np.asarray(raw_probs, dtype=np.float64), 1e-12, 1.0)
        log_p = np.log(p) / self.mc_temperature
        log_p -= np.max(log_p, axis=1, keepdims=True)
        exp_p = np.exp(log_p)
        cal_probs = exp_p / np.sum(exp_p, axis=1, keepdims=True)
        idx = np.argmax(cal_probs * self.mc_multipliers, axis=1)
        class_ids = np.asarray(self.mc_attack_classes, dtype=np.int32)[idx]
        gated = np.where(np.max(cal_probs, axis=1) < self.mc_conf_thresh, -2, class_ids)
        return gated, cal_probs

    def _apply_mc_decision_single(self, raw_probs: np.ndarray) -> Tuple[int, np.ndarray]:
        p = np.clip(np.asarray(raw_probs, dtype=np.float64), 1e-12, 1.0)
        log_p = np.log(p) / self.mc_temperature
        log_p -= np.max(log_p)
        exp_p = np.exp(log_p)
        cal_probs = exp_p / np.sum(exp_p)
        if float(np.max(cal_probs)) < self.mc_conf_thresh:
            return -2, cal_probs
        idx = int(np.argmax(cal_probs * self.mc_multipliers))
        return int(self.mc_attack_classes[idx]), cal_probs

    def predict_batch(self, df: pd.DataFrame) -> pd.DataFrame:
        """Batch inference returning verdict, class, probabilities, anomaly score, and IPS action."""
        proc = preprocess_raw_flows(df)
        X_op = proc[self.op_features].astype(np.float32)
        X_mc = proc[self.mc_features].astype(np.float32)
        X_iso = self._transform_iso_input(proc)

        atk_prob = self.lgbm_binary.predict_proba(X_op)[:, 1]
        mc_probs = self.lgbm_multiclass.predict_proba(X_mc)
        mc_gated_ids, _ = self._apply_mc_decision_batch(mc_probs)
        anom_score = -self.isoforest.score_samples(X_iso)

        is_known_attack = atk_prob >= self.bin_thresh
        # Behavioral-anomaly escalation gate:
        # Exclude normal graceful high-volume established TCP downloads (SYN+ACK+PSH+FIN, large payload, no RST/URG)
        # where LightGBM is >99.9% confident Benign, preventing benign CDN/HTTPS false-positive alerts.
        is_normal_established_tcp = (
            (proc["flag_ack"].values == 1)
            & (proc["flag_urg"].values == 0)
            & (
                (
                    ((proc["flag_rst"].values == 0) | (proc["flag_fin"].values == 1))
                    & (np.asarray(proc["bytes_per_packet"], dtype=np.float64) > 250.0)
                    & (np.asarray(proc["packets"], dtype=np.float64) >= 10)
                    & (atk_prob < 0.005)
                )
                | (
                    (proc["flag_fin"].values == 1)
                    & (np.asarray(proc["packets"], dtype=np.float64) >= 2)
                    & (atk_prob < 0.001)
                )
            )
        )
        is_behavioral_anomaly = (
            (~is_known_attack)
            & (~is_normal_established_tcp)
            & (anom_score >= self.iso_behavioral_anomaly_thresh)
        )

        verdicts = np.where(
            is_known_attack,
            "KNOWN_ATTACK",
            np.where(is_behavioral_anomaly, "BEHAVIORAL_ANOMALY", "BENIGN"),
        )
        is_lateral_port = proc["is_smb_lateral_port"].values == 1
        final_cls_id = np.where(
            is_known_attack,
            np.where(self.lateral_rule_enabled & is_lateral_port, 5, mc_gated_ids),
            np.where(is_behavioral_anomaly, -1, 0),
        )
        final_cls_name = [
            "behavioral-anomaly" if int(c) == -1
            else ("unclassified-known-attack" if int(c) == -2 else CLASS_NAMES[int(c)])
            for c in final_cls_id
        ]
        ips_actions = [
            "REVIEW_BEHAVIORAL_ANOMALY"
            if v == "BEHAVIORAL_ANOMALY"
            else MITRE_MAPPING[c]["ips_action"]
            for v, c in zip(verdicts, final_cls_name)
        ]

        cls_sources = np.where(
            is_known_attack,
            np.where(
                self.lateral_rule_enabled & is_lateral_port,
                "LATERAL_RULE",
                np.where(final_cls_id == -2, "CONFIDENCE_GATE", "LGBM_4CLASS"),
            ),
            np.where(is_behavioral_anomaly, "ISOFOREST", "BINARY_BENIGN"),
        )

        return pd.DataFrame({
            "verdict": verdicts,
            "predicted_class_id": final_cls_id,
            "predicted_class": final_cls_name,
            "classification_source": cls_sources,
            "attack_probability": np.round(atk_prob, 6),
            "anomaly_score": np.round(anom_score, 6),
            "is_behavioral_anomaly": is_behavioral_anomaly,
            "ips_action": ips_actions,
            "ips_action_mode": "ADVISORY_ONLY",
            "manual_approval_required": True,
        })

    def _predict_from_processed(self, proc: pd.DataFrame) -> Dict[str, Any]:
        """Single-flow prediction on an already preprocessed single-row DataFrame."""
        X_op = proc[self.op_features].astype(np.float32)
        X_mc = proc[self.mc_features].astype(np.float32)
        X_iso = self._transform_iso_input(proc)

        atk_prob = float(self.lgbm_binary.predict_proba(X_op)[0, 1])
        mc_probs = self.lgbm_multiclass.predict_proba(X_mc)[0]
        mc_cls_id, cal_probs = self._apply_mc_decision_single(mc_probs)
        anom_score = float(-self.isoforest.score_samples(X_iso)[0])

        is_known = atk_prob >= self.bin_thresh
        is_normal_established_tcp = (
            (int(proc["flag_ack"].iloc[0]) == 1)
            and (int(proc["flag_urg"].iloc[0]) == 0)
            and (
                (
                    (int(proc["flag_rst"].iloc[0]) == 0 or int(proc["flag_fin"].iloc[0]) == 1)
                    and (float(proc["bytes_per_packet"].iloc[0]) > 250.0)
                    and (float(proc["packets"].iloc[0]) >= 10)
                    and (atk_prob < 0.005)
                )
                or (
                    int(proc["flag_fin"].iloc[0]) == 1
                    and (float(proc["packets"].iloc[0]) >= 2)
                    and (atk_prob < 0.001)
                )
            )
        )
        is_behavioral_anomaly = (
            (not is_known)
            and (not is_normal_established_tcp)
            and (anom_score >= self.iso_behavioral_anomaly_thresh)
        )

        if is_known:
            verdict = "KNOWN_ATTACK"
            if self.lateral_rule_enabled and int(proc["is_smb_lateral_port"].iloc[0]) == 1:
                cls_id = 5
                cls_name = CLASS_NAMES[5]
                cls_source = "LATERAL_RULE"
            else:
                cls_id = mc_cls_id
                cls_name = "unclassified-known-attack" if cls_id == -2 else CLASS_NAMES[cls_id]
                cls_source = "CONFIDENCE_GATE" if cls_id == -2 else "LGBM_4CLASS"
        elif is_behavioral_anomaly:
            verdict = "BEHAVIORAL_ANOMALY"
            cls_id = -1
            cls_name = "behavioral-anomaly"
            cls_source = "ISOFOREST"
        else:
            verdict = "BENIGN"
            cls_id = 0
            cls_name = CLASS_NAMES[0]
            cls_source = "BINARY_BENIGN"

        mitre = MITRE_MAPPING.get(cls_name, MITRE_MAPPING["behavioral-anomaly"])
        return {
            "verdict": verdict,
            "predicted_class_id": cls_id,
            "predicted_class": cls_name,
            "classification_source": cls_source,
            "attack_probability": round(atk_prob, 6),
            "class_probabilities": {
                ATTACK_ML_CLASS_NAMES[i]: round(float(cal_probs[i]), 6)
                for i in range(len(ATTACK_ML_CLASS_NAMES))
            },
            "anomaly_score": round(anom_score, 6),
            "is_behavioral_anomaly": bool(is_behavioral_anomaly),
            "mitre_attack": mitre,
            "ips_action": mitre["ips_action"],
            "ips_action_mode": "ADVISORY_ONLY",
            "manual_approval_required": True,
        }

    def _predict_from_fast_single(self, row_dict: Dict[str, float], X_op: np.ndarray) -> Dict[str, Any]:
        """Ultra-fast single-flow prediction using raw LightGBM boosters and fast scalar IsoForest."""
        X_iso = self._transform_iso_single(row_dict)
        X_mc = np.array([[row_dict[f] for f in self.mc_features]], dtype=np.float32)

        if self._bin_booster is not None:
            atk_prob = float(self._bin_booster.predict(X_op, num_threads=1)[0])
        else:
            atk_prob = float(self.lgbm_binary.predict_proba(X_op)[0, 1])

        if self._mc_booster is not None:
            mc_probs = np.asarray(self._mc_booster.predict(X_mc, num_threads=1)[0], dtype=np.float64)
        else:
            mc_probs = self.lgbm_multiclass.predict_proba(X_mc)[0]

        mc_cls_id, cal_probs = self._apply_mc_decision_single(mc_probs)
        anom_score = float(self._fast_iso_score_single(X_iso))

        is_known = atk_prob >= self.bin_thresh
        is_normal_established_tcp = (
            (int(row_dict["flag_ack"]) == 1)
            and (int(row_dict["flag_urg"]) == 0)
            and (
                (
                    (int(row_dict["flag_rst"]) == 0 or int(row_dict["flag_fin"]) == 1)
                    and (row_dict["bytes_per_packet"] > 250.0)
                    and (row_dict["packets"] >= 10.0)
                    and (atk_prob < 0.005)
                )
                or (
                    int(row_dict["flag_fin"]) == 1
                    and (row_dict["packets"] >= 2.0)
                    and (atk_prob < 0.001)
                )
            )
        )
        is_behavioral_anomaly = (
            (not is_known)
            and (not is_normal_established_tcp)
            and (anom_score >= self.iso_behavioral_anomaly_thresh)
        )

        if is_known:
            verdict = "KNOWN_ATTACK"
            if self.lateral_rule_enabled and int(row_dict["is_smb_lateral_port"]) == 1:
                cls_id = 5
                cls_name = CLASS_NAMES[5]
                cls_source = "LATERAL_RULE"
            else:
                cls_id = mc_cls_id
                cls_name = "unclassified-known-attack" if cls_id == -2 else CLASS_NAMES[cls_id]
                cls_source = "CONFIDENCE_GATE" if cls_id == -2 else "LGBM_4CLASS"
        elif is_behavioral_anomaly:
            verdict = "BEHAVIORAL_ANOMALY"
            cls_id = -1
            cls_name = "behavioral-anomaly"
            cls_source = "ISOFOREST"
        else:
            verdict = "BENIGN"
            cls_id = 0
            cls_name = CLASS_NAMES[0]
            cls_source = "BINARY_BENIGN"

        mitre = MITRE_MAPPING.get(cls_name, MITRE_MAPPING["behavioral-anomaly"])
        return {
            "verdict": verdict,
            "predicted_class_id": cls_id,
            "predicted_class": cls_name,
            "classification_source": cls_source,
            "attack_probability": round(atk_prob, 6),
            "class_probabilities": {
                ATTACK_ML_CLASS_NAMES[i]: round(float(cal_probs[i]), 6)
                for i in range(len(ATTACK_ML_CLASS_NAMES))
            },
            "anomaly_score": round(anom_score, 6),
            "is_behavioral_anomaly": bool(is_behavioral_anomaly),
            "mitre_attack": mitre,
            "ips_action": mitre["ips_action"],
            "ips_action_mode": "ADVISORY_ONLY",
            "manual_approval_required": True,
        }

    def reset_window_state(self) -> None:
        """Clear live sliding-window host state."""
        self.window_tracker.reset()

    def _enrich_with_window_state(
        self,
        flow: Dict[str, Any],
        timestamp: Optional[float] = None,
        force: bool = False,
    ) -> Dict[str, Any]:
        win_feats = self.window_tracker.record_and_compute(flow, timestamp=timestamp)
        if force:
            return {**flow, **win_feats}
        merged = dict(flow)
        for k, v in win_feats.items():
            if merged.get(k) is None:
                merged[k] = v
        return merged

    def predict_flow(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        """Single-flow real-time prediction for API/SIEM integration (~1-2 ms)."""
        target_flow = self._enrich_with_window_state(flow) if self.enable_window_state else flow
        row_dict, X_op = preprocess_single_flow(target_flow, self.op_features)
        return self._predict_from_fast_single(row_dict, X_op)

    def predict_stream_flow(
        self,
        flow: Dict[str, Any],
        timestamp: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Stateful streaming prediction that computes live 60s host-window features automatically."""
        enriched = self._enrich_with_window_state(flow, timestamp=timestamp, force=True)
        row_dict, X_op = preprocess_single_flow(enriched, self.op_features)
        return self._predict_from_fast_single(row_dict, X_op)

    def explain_flow(self, flow: Dict[str, Any], role: str = "tier1") -> Dict[str, Any]:
        """Single-flow prediction + Role-Aware TreeSHAP Explanation ('tier1', 'tier2', 'tier3')."""
        if self.xai is None:
            raise RuntimeError("XAI engine is disabled. Initialize NIDPSPipeline(enable_xai=True).")
        target_flow = self._enrich_with_window_state(flow) if self.enable_window_state else flow
        row_dict, X_op = preprocess_single_flow(target_flow, self.op_features)
        pred = self._predict_from_fast_single(row_dict, X_op)
        X_mc = np.array([[row_dict[f] for f in self.mc_features]], dtype=np.float32)
        return self.xai.explain_flow(
            X_op, pred, role=role, flow_meta=target_flow, row_vals_dict=row_dict, X_mc_row=X_mc
        )

    def explain_stream_flow(
        self,
        flow: Dict[str, Any],
        role: str = "tier1",
        timestamp: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Stateful streaming prediction + Role-Aware TreeSHAP Explanation using live 60s window."""
        if self.xai is None:
            raise RuntimeError("XAI engine is disabled. Initialize NIDPSPipeline(enable_xai=True).")
        enriched = self._enrich_with_window_state(flow, timestamp=timestamp, force=True)
        row_dict, X_op = preprocess_single_flow(enriched, self.op_features)
        pred = self._predict_from_fast_single(row_dict, X_op)
        X_mc = np.array([[row_dict[f] for f in self.mc_features]], dtype=np.float32)
        return self.xai.explain_flow(
            X_op, pred, role=role, flow_meta=enriched, row_vals_dict=row_dict, X_mc_row=X_mc
        )


if __name__ == "__main__":
    # Quick end-to-end smoke test on a synthetic SYN-only lateral movement flow
    pipe = NIDPSPipeline()
    sample_flow = {
        "src_ip": "a1b2c3d4e5f6",
        "duration_s": 0.0,
        "bytes": 44,
        "packets": 1,
        "bytes_per_packet": 44.0,
        "tos": 0,
        "proto_tcp": 1,
        "proto_udp": 0,
        "proto_icmp": 0,
        "flag_syn": 1,
        "flag_ack": 0,
        "flag_fin": 0,
        "flag_rst": 1,
        "flag_psh": 0,
        "flag_urg": 0,
        "flag_count": 2,
        "is_syn_only": 0,
        "is_encrypted_port": 0,
        "src_port": 51234,
        "dst_port": 445,
        "src_port_category": "ephemeral",
        "dst_port_category": "well_known",
        "flow_duration_class": "instant",
    }
    print("=== Prediction ===")
    print(json.dumps(pipe.predict_flow(sample_flow), indent=2))
    print("\n=== Tier-1 Explanation ===")
    print(json.dumps(pipe.explain_flow(sample_flow, role="tier1"), indent=2))
    print("\n=== Tier-2 Explanation ===")
    print(json.dumps(pipe.explain_flow(sample_flow, role="tier2"), indent=2))
