"""
================================================================================
MODULE 3B: attack_data_extractor.py — Attack-Only 5-Class Extractor
================================================================================
Extracts attack-only (label_multiclass IN (1, 2, 3, 4, 5)) temporal splits
from apex_ids2026_hc_subset.parquet using DuckDB:
  - Preserves 100% of rare-class rows (2, 3, 4, 5) as individual rows (weight=1).
  - Computes 8 strictly causal past-60s host-window behavioral features per split
    (never crossing split boundaries, never looking into the future).
  - Computes 4 broad IANA service-group flags from dst_port.
  - Compresses reconnaissance (1) by quantized base + window + service-group
    signatures with exact flow_weight multiplicity.
  - Verifies exact flow conservation against extraction_metadata.json.
================================================================================
"""
import json
import shutil
import sys
import time
from pathlib import Path

import duckdb
import numpy as np
import pandas as pd

_THIS_DIR = str(Path(__file__).resolve().parent)
_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
for _p in (_THIS_DIR, _PIPELINE_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from .config import (
        ATTACK_CLASS_IDS,
        AUTH_REMOTE_PORTS,
        CLASS_NAMES,
        DATA_DIR,
        MAIL_CACHE_DB_PORTS,
        RANDOM_SEED,
        RAW_PARQUET_PATH,
        SMB_LATERAL_PORTS,
        TRAIN_END_DATE,
        VAL_END_DATE,
        WEB_SERVICE_PORTS,
    )
    from .data_extractor import _add_derived_columns
except ImportError:
    from config import (
        ATTACK_CLASS_IDS,
        AUTH_REMOTE_PORTS,
        CLASS_NAMES,
        DATA_DIR,
        MAIL_CACHE_DB_PORTS,
        RANDOM_SEED,
        RAW_PARQUET_PATH,
        SMB_LATERAL_PORTS,
        TRAIN_END_DATE,
        VAL_END_DATE,
        WEB_SERVICE_PORTS,
    )
    from data_extractor import _add_derived_columns


ATTACK_EXTRACTION_MODE = "ATTACK_ONLY_5CLASS_CAUSAL_60S_WINDOW_V1"


def _port_in_sql(ports: frozenset) -> str:
    return ", ".join(str(int(p)) for p in sorted(ports))


def _attack_window_query(parquet_path: str, date_where: str) -> str:
    auth_ports = _port_in_sql(AUTH_REMOTE_PORTS)
    web_ports = _port_in_sql(WEB_SERVICE_PORTS)
    mail_ports = _port_in_sql(MAIL_CACHE_DB_PORTS)
    smb_ports = _port_in_sql(SMB_LATERAL_PORTS)

    return f"""
    WITH step1 AS (
      SELECT
        CASE
            WHEN CAST(duration_s AS DOUBLE) <= 0.0 THEN 0.0
            WHEN CAST(duration_s AS DOUBLE) <= 2.0 THEN ROUND(CAST(duration_s AS DOUBLE), 2)
            ELSE ROUND(CAST(duration_s AS DOUBLE), 0)
        END AS duration_s,
        CASE
            WHEN CAST(bytes AS BIGINT) <= 512 THEN CAST(bytes AS BIGINT)
            ELSE CAST(ROUND(POW(10.0, ROUND(LOG10(CAST(bytes AS DOUBLE) + 1.0), 2))) AS BIGINT)
        END AS bytes,
        CASE
            WHEN CAST(packets AS BIGINT) <= 12 THEN CAST(packets AS BIGINT)
            ELSE CAST(ROUND(POW(10.0, ROUND(LOG10(CAST(packets AS DOUBLE) + 1.0), 2))) AS BIGINT)
        END AS packets,
        CAST(tos AS INTEGER) AS tos,
        CAST(proto_tcp AS TINYINT) AS proto_tcp,
        CAST(proto_udp AS TINYINT) AS proto_udp,
        CAST(proto_icmp AS TINYINT) AS proto_icmp,
        CAST(flag_syn AS TINYINT) AS flag_syn,
        CAST(flag_ack AS TINYINT) AS flag_ack,
        CAST(flag_fin AS TINYINT) AS flag_fin,
        CAST(flag_rst AS TINYINT) AS flag_rst,
        CAST(flag_psh AS TINYINT) AS flag_psh,
        CAST(flag_urg AS TINYINT) AS flag_urg,
        CAST(flag_count AS TINYINT) AS flag_count,
        CAST(is_syn_only AS TINYINT) AS is_syn_only,
        CAST(is_encrypted_port AS TINYINT) AS is_encrypted_port,
        CASE
            WHEN CAST(src_port AS INTEGER) < 1024 THEN CAST(src_port AS INTEGER)
            ELSE (CAST(src_port AS INTEGER) // 512) * 512
        END AS src_port,
        CASE src_port_category
            WHEN 'well_known' THEN 0 WHEN 'well-known' THEN 0
            WHEN 'registered' THEN 1
            WHEN 'ephemeral' THEN 2 WHEN 'dynamic' THEN 2
            ELSE 3
        END AS src_port_cat_id,
        CASE dst_port_category
            WHEN 'well_known' THEN 0 WHEN 'well-known' THEN 0
            WHEN 'registered' THEN 1
            WHEN 'ephemeral' THEN 2 WHEN 'dynamic' THEN 2
            ELSE 3
        END AS dst_port_cat_id,
        CASE flow_duration_class
            WHEN 'instant' THEN 0
            WHEN 'short' THEN 1
            WHEN 'medium' THEN 2
            WHEN 'long' THEN 3
            ELSE 4
        END AS duration_class_id,
        COALESCE(CAST(dst_port AS INTEGER), -1) AS dst_port_int,
        CASE WHEN COALESCE(CAST(dst_port AS INTEGER), -1) IN ({auth_ports}) THEN 1 ELSE 0 END::TINYINT AS is_auth_remote_port,
        CASE WHEN COALESCE(CAST(dst_port AS INTEGER), -1) IN ({web_ports}) THEN 1 ELSE 0 END::TINYINT AS is_web_port,
        CASE WHEN COALESCE(CAST(dst_port AS INTEGER), -1) IN ({mail_ports}) THEN 1 ELSE 0 END::TINYINT AS is_mail_cache_db_port,
        CASE WHEN COALESCE(CAST(dst_port AS INTEGER), -1) IN ({smb_ports}) THEN 1 ELSE 0 END::TINYINT AS is_smb_lateral_port,
        CAST(label_binary AS TINYINT) AS label_binary,
        CAST(label_multiclass AS TINYINT) AS label_multiclass,
        date,
        flow_start,
        src_ip,
        dst_ip,
        LAG(flow_start) OVER (
            PARTITION BY src_ip, COALESCE(CAST(dst_port AS INTEGER), -1)
            ORDER BY flow_start
        ) AS prev_dport_ts,
        LAG(flow_start) OVER (
            PARTITION BY src_ip, dst_ip
            ORDER BY flow_start
        ) AS prev_dip_ts
      FROM read_parquet('{parquet_path}')
      WHERE ({date_where}) AND label_multiclass IN (1, 2, 3, 4, 5)
    ),
    step2 AS (
      SELECT
        *,
        CASE
            WHEN prev_dport_ts IS NULL OR EXTRACT(EPOCH FROM (flow_start - prev_dport_ts)) > 60.0 THEN 1
            ELSE 0
        END AS is_new_dport,
        CASE
            WHEN prev_dip_ts IS NULL OR EXTRACT(EPOCH FROM (flow_start - prev_dip_ts)) > 60.0 THEN 1
            ELSE 0
        END AS is_new_dip
      FROM step1
    ),
    windowed AS (
      SELECT
        duration_s, bytes, packets, tos, proto_tcp, proto_udp, proto_icmp,
        flag_syn, flag_ack, flag_fin, flag_rst, flag_psh, flag_urg, flag_count,
        is_syn_only, is_encrypted_port, src_port, src_port_cat_id, dst_port_cat_id,
        duration_class_id,
        is_auth_remote_port, is_web_port, is_mail_cache_db_port, is_smb_lateral_port,
        label_binary, label_multiclass, date, src_ip,
        CAST(COUNT(*) OVER w_src AS DOUBLE) AS src_flows_60s,
        CAST(GREATEST(1, SUM(is_new_dport) OVER w_src) AS DOUBLE) AS src_unique_dst_ports_60s,
        CAST(GREATEST(1, SUM(is_new_dip) OVER w_src) AS DOUBLE) AS src_unique_dst_ips_60s,
        LEAST(
            1.0,
            CAST(GREATEST(1, SUM(is_new_dport) OVER w_src) AS DOUBLE)
            / GREATEST(CAST(COUNT(*) OVER w_src AS DOUBLE), 1.0)
        ) AS src_port_diversity_ratio_60s,
        CAST(
            COUNT(*) OVER (
                PARTITION BY src_ip, dst_port_int
                ORDER BY flow_start
                RANGE BETWEEN INTERVAL 60 SECONDS PRECEDING AND CURRENT ROW
            ) AS DOUBLE
        ) AS src_same_dport_flows_60s,
        CAST(
            COUNT(*) OVER (
                PARTITION BY src_ip, dst_ip
                ORDER BY flow_start
                RANGE BETWEEN INTERVAL 60 SECONDS PRECEDING AND CURRENT ROW
            ) AS DOUBLE
        ) AS src_dst_pair_flows_60s,
        CAST(AVG(CAST(is_syn_only AS DOUBLE)) OVER w_src AS DOUBLE) AS src_syn_only_ratio_60s,
        CAST(COALESCE(STDDEV_POP(CAST(bytes AS DOUBLE)) OVER w_src, 0.0) AS DOUBLE) AS src_bytes_std_60s
      FROM step2
      WINDOW w_src AS (
          PARTITION BY src_ip
          ORDER BY flow_start
          RANGE BETWEEN INTERVAL 60 SECONDS PRECEDING AND CURRENT ROW
      )
    ),
    minority_events AS (
      SELECT
        duration_s, bytes, packets, tos, proto_tcp, proto_udp, proto_icmp,
        flag_syn, flag_ack, flag_fin, flag_rst, flag_psh, flag_urg, flag_count,
        is_syn_only, is_encrypted_port, src_port, src_port_cat_id, dst_port_cat_id,
        duration_class_id,
        is_auth_remote_port, is_web_port, is_mail_cache_db_port, is_smb_lateral_port,
        src_flows_60s, src_unique_dst_ports_60s, src_unique_dst_ips_60s,
        src_port_diversity_ratio_60s, src_same_dport_flows_60s, src_dst_pair_flows_60s,
        src_syn_only_ratio_60s, src_bytes_std_60s,
        label_binary, label_multiclass,
        1::BIGINT AS flow_weight, date, src_ip
      FROM windowed
      WHERE label_multiclass IN (2, 3, 4, 5)
    ),
    recon_groups AS (
      SELECT
        duration_s, bytes, packets, tos, proto_tcp, proto_udp, proto_icmp,
        flag_syn, flag_ack, flag_fin, flag_rst, flag_psh, flag_urg, flag_count,
        is_syn_only, is_encrypted_port, src_port, src_port_cat_id, dst_port_cat_id,
        duration_class_id,
        is_auth_remote_port, is_web_port, is_mail_cache_db_port, is_smb_lateral_port,
        AVG(src_flows_60s) AS src_flows_60s,
        AVG(src_unique_dst_ports_60s) AS src_unique_dst_ports_60s,
        AVG(src_unique_dst_ips_60s) AS src_unique_dst_ips_60s,
        AVG(src_port_diversity_ratio_60s) AS src_port_diversity_ratio_60s,
        AVG(src_same_dport_flows_60s) AS src_same_dport_flows_60s,
        AVG(src_dst_pair_flows_60s) AS src_dst_pair_flows_60s,
        AVG(src_syn_only_ratio_60s) AS src_syn_only_ratio_60s,
        AVG(src_bytes_std_60s) AS src_bytes_std_60s,
        label_binary, label_multiclass,
        COUNT(*) AS flow_weight, MIN(date) AS date, ANY_VALUE(src_ip) AS src_ip
      FROM windowed
      WHERE label_multiclass = 1
      GROUP BY
        duration_s, bytes, packets, tos, proto_tcp, proto_udp, proto_icmp,
        flag_syn, flag_ack, flag_fin, flag_rst, flag_psh, flag_urg, flag_count,
        is_syn_only, is_encrypted_port, src_port, src_port_cat_id, dst_port_cat_id,
        duration_class_id,
        is_auth_remote_port, is_web_port, is_mail_cache_db_port, is_smb_lateral_port,
        ROUND(LOG10(src_flows_60s + 1.0), 1),
        ROUND(LOG10(src_unique_dst_ports_60s + 1.0), 1),
        ROUND(LOG10(src_unique_dst_ips_60s + 1.0), 1),
        ROUND(src_port_diversity_ratio_60s, 1),
        ROUND(LOG10(src_same_dport_flows_60s + 1.0), 1),
        ROUND(LOG10(src_dst_pair_flows_60s + 1.0), 1),
        ROUND(src_syn_only_ratio_60s, 1),
        ROUND(LOG10(src_bytes_std_60s + 1.0), 1),
        label_binary, label_multiclass
    )
    SELECT * FROM minority_events
    UNION ALL
    SELECT * FROM recon_groups
    """


def extract_attack_datasets(force: bool = False) -> dict:
    """Extract attack-only 5-class splits with causal 60s window & service-group features."""
    meta_path = DATA_DIR / "attack_extraction_metadata.json"
    required_files = [
        DATA_DIR / "attack_train.parquet",
        DATA_DIR / "attack_val.parquet",
        DATA_DIR / "attack_test.parquet",
        meta_path,
    ]
    if not force and all(p.exists() for p in required_files):
        existing = json.loads(meta_path.read_text(encoding="utf-8"))
        if existing.get("mode") == ATTACK_EXTRACTION_MODE:
            print("[AttackExtractor] Existing attack-only splits found; skipping re-extraction.")
            return existing

    base_meta_path = DATA_DIR / "extraction_metadata.json"
    expected_attacks = None
    if base_meta_path.is_file():
        base_meta = json.loads(base_meta_path.read_text(encoding="utf-8"))
        expected_attacks = {
            sp: int(base_meta[sp]["binary_counts"]["1"])
            for sp in ("train", "val", "test")
        }

    t0 = time.time()
    p_str = str(RAW_PARQUET_PATH).replace("\\", "/")
    tmp_dir = DATA_DIR / "_duckdb_tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    tmp_str = str(tmp_dir).replace("\\", "/")

    con = duckdb.connect()
    con.execute("PRAGMA threads=8;")
    con.execute("PRAGMA memory_limit='6GB';")
    con.execute(f"PRAGMA temp_directory='{tmp_str}';")

    print("=" * 76)
    print("  ATTACK-ONLY 5-CLASS EXTRACTION (CAUSAL 60s WINDOW + SERVICE GROUPS)")
    print("=" * 76)

    splits_cfg = [
        ("train", f"date <= DATE '{TRAIN_END_DATE}'", DATA_DIR / "attack_train.pending.parquet", DATA_DIR / "attack_train.parquet"),
        ("val", f"date > DATE '{TRAIN_END_DATE}' AND date <= DATE '{VAL_END_DATE}'", DATA_DIR / "attack_val.pending.parquet", DATA_DIR / "attack_val.parquet"),
        ("test", f"date > DATE '{VAL_END_DATE}'", DATA_DIR / "attack_test.pending.parquet", DATA_DIR / "attack_test.parquet"),
    ]

    split_stats = {}
    try:
        for sp_name, where_sql, pending_path, _ in splits_cfg:
            t_s = time.time()
            print(f"\n[AttackExtractor] Scanning {sp_name.upper()} attack window ({where_sql})...", flush=True)
            n_buckets = 4 if sp_name == "train" else 1
            if n_buckets == 1:
                q = _attack_window_query(p_str, where_sql)
                df = con.execute(q).df()
            else:
                bucket_dfs = []
                for b in range(n_buckets):
                    b_where = f"({where_sql}) AND (ABS(HASH(src_ip)) % {n_buckets}) = {b}"
                    print(f"  [Bucket {b + 1}/{n_buckets}] Extracting {sp_name.upper()}...", flush=True)
                    q = _attack_window_query(p_str, b_where)
                    bucket_dfs.append(con.execute(q).df())
                df = pd.concat(bucket_dfs, ignore_index=True)
                del bucket_dfs
            df = _add_derived_columns(df)
            df = df.sample(frac=1.0, random_state=RANDOM_SEED).reset_index(drop=True)
            df.to_parquet(pending_path, index=False, compression="snappy")

            w = np.asarray(df["flow_weight"], dtype=np.int64)
            total_flows = int(w.sum())
            if expected_attacks is not None and total_flows != expected_attacks[sp_name]:
                raise RuntimeError(
                    f"Attack flow conservation failed on {sp_name}: "
                    f"expected {expected_attacks[sp_name]:,}, got {total_flows:,}."
                )

            cls_w_series = df.groupby("label_multiclass")["flow_weight"].sum()
            cls_w = {int(str(k)): int(str(v)) for k, v in cls_w_series.items()}
            mem_mb = df.memory_usage(deep=True).sum() / 1e6

            print(
                f"  -> {sp_name.upper()}: Attack Flows = {total_flows:>10,} | "
                f"Extracted Rows = {len(df):>9,} ({mem_mb:.1f} MB RAM, {time.time() - t_s:.1f}s)",
                flush=True,
            )
            for cid in ATTACK_CLASS_IDS:
                print(f"     Class {cid} ({CLASS_NAMES[cid]:16s}): {cls_w.get(cid, 0):>10,} flows", flush=True)

            split_stats[sp_name] = {
                "rows": total_flows,
                "extracted_rows": int(len(df)),
                "class_counts": cls_w,
                "ram_mb": round(float(mem_mb), 2),
                "date_min": str(df["date"].min())[:10],
                "date_max": str(df["date"].max())[:10],
            }
    finally:
        con.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    meta = {
        "mode": ATTACK_EXTRACTION_MODE,
        "source_parquet": str(RAW_PARQUET_PATH),
        "total_attack_flows": int(sum(s["rows"] for s in split_stats.values())),
        "extraction_seconds": round(time.time() - t0, 2),
        "train": split_stats["train"],
        "val": split_stats["val"],
        "test": split_stats["test"],
    }
    pending_meta = DATA_DIR / "attack_extraction_metadata.pending.json"
    pending_meta.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    for _, _, pending_path, final_path in splits_cfg:
        pending_path.replace(final_path)
    pending_meta.replace(meta_path)
    print(f"\n[AttackExtractor] Completed in {meta['extraction_seconds']}s!", flush=True)
    return meta


if __name__ == "__main__":
    extract_attack_datasets(force=True)
