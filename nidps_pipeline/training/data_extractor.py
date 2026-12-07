"""
================================================================================
MODULE 3: data_extractor.py — Full 69.11M Out-of-Core Multiplicity Extractor
================================================================================
How the extractor handles the full corpus:
  DuckDB scans every split. Majority classes are grouped by their quantized
  feature and label signature with exact multiplicity weights. Every original
  event in the four minority attack classes is retained as an individual row
  with weight 1, preserving their event-level feature diversity:
    - Train Window (Days 1-30) : SUM(flow_weight) = 50,067,321 flows (100%)
    - Val Window   (Days 31-37): SUM(flow_weight) = 10,594,247 flows (100%)
    - Test Window  (Days 38-44): SUM(flow_weight) =  8,445,450 flows (100%)
    - Total Processed          : SUM(flow_weight) = 69,107,018 flows (100%)
================================================================================
"""
import json
import sys
import time
from pathlib import Path
import duckdb
import numpy as np
import pandas as pd

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from config import (
    CLASS_NAMES,
    DATA_DIR,
    RANDOM_SEED,
    RAW_PARQUET_PATH,
    TRAIN_END_DATE,
    VAL_END_DATE,
)


def _multiplicity_with_weight_query(parquet_path: str, date_where: str) -> str:
    return f"""
    WITH base AS (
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
        CAST(label_binary AS TINYINT) AS label_binary,
        CAST(label_multiclass AS TINYINT) AS label_multiclass,
        date,
        src_ip
      FROM read_parquet('{parquet_path}')
      WHERE {date_where}
    ),
    minority_events AS (
      SELECT
        duration_s, bytes, packets, tos, proto_tcp, proto_udp, proto_icmp,
        flag_syn, flag_ack, flag_fin, flag_rst, flag_psh, flag_urg, flag_count,
        is_syn_only, is_encrypted_port, src_port, src_port_cat_id, dst_port_cat_id,
        duration_class_id, label_binary, label_multiclass,
        1::BIGINT AS flow_weight, date, src_ip
      FROM base
      WHERE label_multiclass IN (2, 3, 4, 5)
    ),
    majority_groups AS (
      SELECT
        duration_s, bytes, packets, tos, proto_tcp, proto_udp, proto_icmp,
        flag_syn, flag_ack, flag_fin, flag_rst, flag_psh, flag_urg, flag_count,
        is_syn_only, is_encrypted_port, src_port, src_port_cat_id, dst_port_cat_id,
        duration_class_id, label_binary, label_multiclass,
        COUNT(*) AS flow_weight, MIN(date) AS date, ANY_VALUE(src_ip) AS src_ip
      FROM base
      WHERE label_multiclass IN (0, 1)
      GROUP BY
        duration_s, bytes, packets, tos, proto_tcp, proto_udp, proto_icmp,
        flag_syn, flag_ack, flag_fin, flag_rst, flag_psh, flag_urg, flag_count,
        is_syn_only, is_encrypted_port, src_port, src_port_cat_id, dst_port_cat_id,
        duration_class_id, label_binary, label_multiclass
    )
    SELECT * FROM minority_events
    UNION ALL
    SELECT * FROM majority_groups
    """


def _add_derived_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Compute all derived rate and ratio columns consistently in float32."""
    dur = np.asarray(df["duration_s"], dtype=np.float64)
    byts = np.asarray(df["bytes"], dtype=np.float64)
    pkts = np.maximum(np.asarray(df["packets"], dtype=np.float64), 1.0)
    safe_dur = np.maximum(dur, 0.001)

    bps = byts / safe_dur
    pps = pkts / safe_dur
    bpp = byts / pkts

    df["bytes_per_sec"] = bps.astype(np.float32)
    df["packets_per_sec"] = pps.astype(np.float32)
    df["bytes_per_packet"] = bpp.astype(np.float32)
    df["log_bytes"] = np.log10(byts + 1.0).astype(np.float32)
    df["log_packets"] = np.log10(pkts + 1.0).astype(np.float32)
    df["log_duration"] = np.log10(np.maximum(dur, 0.0) + 1.0).astype(np.float32)
    df["log_bytes_per_sec"] = np.log10(bps + 1.0).astype(np.float32)
    df["log_packets_per_sec"] = np.log10(pps + 1.0).astype(np.float32)

    flag_syn = np.asarray(df["flag_syn"], dtype=np.float32)
    flag_ack = np.asarray(df["flag_ack"], dtype=np.float32)
    flag_rst = np.asarray(df["flag_rst"], dtype=np.float32)
    flag_psh = np.asarray(df["flag_psh"], dtype=np.float32)
    flag_count = np.asarray(df["flag_count"], dtype=np.float32)
    df["syn_ack_ratio"] = (flag_syn / (flag_ack + 1.0)).astype(np.float32)
    df["rst_flag_ratio"] = (flag_rst / (flag_count + 1.0)).astype(np.float32)
    df["psh_flag_ratio"] = (flag_psh / (flag_count + 1.0)).astype(np.float32)
    df["is_zero_duration"] = (dur <= 0.0).astype(np.int8)
    df["is_single_packet"] = (np.asarray(df["packets"]) == 1).astype(np.int8)

    for c in df.select_dtypes(include=["float64"]).columns:
        df[c] = df[c].astype(np.float32)
    return df


def extract_full_69m_datasets(force: bool = True) -> dict:
    """
    Preserve minority-class events individually and weight-compress majority flows.
    """
    meta_path = DATA_DIR / "extraction_metadata.json"
    required_files = [
        DATA_DIR / "train.parquet",
        DATA_DIR / "val.parquet",
        DATA_DIR / "test.parquet",
        meta_path,
    ]
    if not force and all(p.exists() for p in required_files):
        existing_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if existing_meta.get("mode") == "FULL_CORPUS_RAW_MINORITY_WEIGHTED_MAJORITY":
            print("[DataExtractor] Current extraction format already exists; skipping re-extraction.")
            return existing_meta

    t0 = time.time()
    p_str = str(RAW_PARQUET_PATH).replace("\\", "/")
    con = duckdb.connect()
    con.execute("PRAGMA threads=8;")
    con.execute("PRAGMA memory_limit='5GB';")

    print("=" * 76)
    print("  FULL CORPUS EXTRACTION: RAW MINORITY EVENTS + WEIGHTED MAJORITY GROUPS")
    print("=" * 76)

    splits_cfg = [
        ("train", f"date <= DATE '{TRAIN_END_DATE}'", DATA_DIR / "train.pending.parquet", DATA_DIR / "train.parquet"),
        ("val", f"date > DATE '{TRAIN_END_DATE}' AND date <= DATE '{VAL_END_DATE}'", DATA_DIR / "val.pending.parquet", DATA_DIR / "val.parquet"),
        ("test", f"date > DATE '{VAL_END_DATE}'", DATA_DIR / "test.pending.parquet", DATA_DIR / "test.parquet"),
    ]

    full_counts = {}
    split_stats = {}

    for sp_name, where_sql, pending_path, _ in splits_cfg:
        t_s = time.time()
        print(f"\n[DataExtractor] Scanning 100% of {sp_name.upper()} window ({where_sql})...")
        q = _multiplicity_with_weight_query(p_str, where_sql)
        df = con.execute(q).df()
        df = _add_derived_columns(df)
        df = df.sample(frac=1.0, random_state=RANDOM_SEED).reset_index(drop=True)
        df.to_parquet(pending_path, index=False, compression="snappy")

        w = np.asarray(df["flow_weight"], dtype=np.int64)
        total_flows = int(w.sum())
        cls_w_series = df.groupby("label_multiclass")["flow_weight"].sum()
        bin_w_series = df.groupby("label_binary")["flow_weight"].sum()
        cls_w = {int(str(k)): int(str(v)) for k, v in cls_w_series.items()}
        bin_w = {int(str(k)): int(str(v)) for k, v in bin_w_series.items()}
        full_counts[sp_name] = cls_w
        mem_mb = df.memory_usage(deep=True).sum() / 1e6

        print(f"  -> {sp_name.upper()}: Represented Flows = {total_flows:>11,} | Extracted Rows = {len(df):>9,} ({mem_mb:.1f} MB RAM, {time.time()-t_s:.1f}s)")
        for cid in range(6):
            print(f"     Class {cid} ({CLASS_NAMES[cid]:16s}): {full_counts[sp_name].get(cid, 0):>11,} flows (100.0%)")

        ip_count = con.execute(
            f"SELECT COUNT(DISTINCT src_ip) FROM read_parquet('{p_str}') WHERE {where_sql}"
        ).fetchone()
        if ip_count is None or ip_count[0] is None:
            raise RuntimeError(f"Exact source-IP count failed for {sp_name} split.")
        exact_unique_ips = int(ip_count[0])
        split_stats[sp_name] = {
            "rows": total_flows,
            "extracted_rows": int(len(df)),
            "minority_event_rows_preserved": int(
                round(float(df.loc[df["label_multiclass"].isin([2, 3, 4, 5]), "flow_weight"].sum()))
            ),
            "minority_classes_preserved_as_individual_rows": [2, 3, 4, 5],
            "majority_compressed_rows": int(
                df["label_multiclass"].isin([0, 1]).sum()
            ),
            "represented_flows_per_extracted_row": round(total_flows / max(len(df), 1), 2),
            "ram_mb": round(float(mem_mb), 2),
            "class_counts": full_counts[sp_name],
            "binary_counts": bin_w,
            "unique_src_ips": exact_unique_ips,
            "date_min": str(df["date"].min())[:10],
            "date_max": str(df["date"].max())[:10],
        }

    # Exact Unseen-Attacker IP audit across full 8.45M Test Window vs 50.07M Train Window in DuckDB
    unseen_q = f"""
    WITH train_ips AS (
        SELECT DISTINCT src_ip FROM read_parquet('{p_str}') WHERE date <= DATE '{TRAIN_END_DATE}'
    )
    SELECT
        COUNT(*) AS total_test_attacks,
        SUM(CASE WHEN t.src_ip IS NULL THEN 1 ELSE 0 END) AS unseen_ip_attacks
    FROM read_parquet('{p_str}') f
    LEFT JOIN train_ips t ON f.src_ip = t.src_ip
    WHERE f.date > DATE '{VAL_END_DATE}' AND f.label_binary = 1
    """
    unseen_counts = con.execute(unseen_q).fetchone()
    if unseen_counts is None:
        raise RuntimeError("Raw unseen-attacker flow count query returned no result.")
    tot_atk, unseen_atk = unseen_counts
    unseen_pct = float(unseen_atk) / max(float(tot_atk), 1.0) * 100.0
    print(f"\n[DataExtractor] Full 8.45M Test Unseen-Attacker Flows: {unseen_atk:,} / {tot_atk:,} ({unseen_pct:.2f}%)")

    source_count = con.execute(
        f"SELECT COUNT(*) FROM read_parquet('{p_str}')"
    ).fetchone()
    if source_count is None or source_count[0] is None:
        raise RuntimeError("Could not verify the full source row count.")
    processed_count = sum(split["rows"] for split in split_stats.values())
    if processed_count != int(source_count[0]):
        raise RuntimeError(
            f"Extraction row conservation failed: source={int(source_count[0])}, "
            f"represented={processed_count}."
        )

    meta = {
        "mode": "FULL_CORPUS_RAW_MINORITY_WEIGHTED_MAJORITY",
        "source_parquet": str(RAW_PARQUET_PATH),
        "total_dataset_flows": int(sum(s["rows"] for s in split_stats.values())),
        "extraction_seconds": round(time.time() - t0, 2),
        "full_corpus_counts": full_counts,
        "train": split_stats["train"],
        "val": split_stats["val"],
        "test": split_stats["test"],
        "unseen_attacker_flow_pct_in_test": round(unseen_pct, 2),
        "unseen_attacker_flows_in_test": int(unseen_atk),
        "total_attack_flows_in_test": int(tot_atk),
    }
    pending_meta = DATA_DIR / "extraction_metadata.pending.json"
    pending_meta.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    for _, _, pending_path, final_path in splits_cfg:
        pending_path.replace(final_path)
    pending_meta.replace(meta_path)
    con.close()
    print(f"[DataExtractor] Full 69,107,018-flow extraction completed in {meta['extraction_seconds']}s!")
    return meta


if __name__ == "__main__":
    extract_full_69m_datasets(force=True)
