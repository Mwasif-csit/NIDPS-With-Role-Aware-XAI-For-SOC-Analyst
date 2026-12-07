"""
================================================================================
MODULE 2: iso_subspace.py — Benign-Only Empirical Density Subspace Transformer
================================================================================
Purpose:
  Transforms raw flow features into a 6-dimensional Benign-Calibrated Anomaly
  Subspace fitted STRICTLY on 100% of the 18,843,497 Benign training flows
  (Days 1-30, label_binary == 0, ZERO attack labels).
  Supports multiplicity weights (`flow_weight`) so every single one of the
  18.84M Benign training flows contributes its exact empirical frequency.
================================================================================
"""
from typing import Optional
import numpy as np
import pandas as pd


class BenignSubspaceTransformer:
    """
    6D Benign-Calibrated Anomaly Subspace:
      1. nll1      : Fine benign empirical negative log-likelihood
      2. nll2      : Coarse benign empirical negative log-likelihood
      3. nll3      : Port-context benign empirical negative log-likelihood
      4. syn_probe : Continuous SYN-only / URG / Xmas small-payload probe intensity
      5. bpp_c     : Clipped small-payload deviation from benign core
      6. pkts_c    : Clipped low-packet-count deviation from benign core
    """

    def __init__(self):
        self.f1_map = {}
        self.f2_map = {}
        self.f3_map = {}
        self.n_ben = 1.0
        self.feature_names_out = ["nll1", "nll2", "nll3", "syn_probe", "bpp_c", "pkts_c"]

    @staticmethod
    def _make_keys(df: pd.DataFrame):
        pkts = pd.to_numeric(df["packets"], errors="coerce").fillna(1).values
        byts = pd.to_numeric(df["bytes"], errors="coerce").fillna(0).values
        bpp = pd.to_numeric(df["bytes_per_packet"], errors="coerce").fillna(0).values
        dur = pd.to_numeric(df["duration_s"], errors="coerce").fillna(0).values
        fin = pd.to_numeric(df["flag_fin"], errors="coerce").fillna(0).values.astype(int)
        icmp = pd.to_numeric(df["proto_icmp"], errors="coerce").fillna(0).values.astype(int)
        tcp = pd.to_numeric(df["proto_tcp"], errors="coerce").fillna(0).values.astype(int)
        udp = pd.to_numeric(df["proto_udp"], errors="coerce").fillna(0).values.astype(int)
        syn_only = pd.to_numeric(df["is_syn_only"], errors="coerce").fillna(0).values.astype(int)
        ack = pd.to_numeric(df["flag_ack"], errors="coerce").fillna(0).values.astype(int)
        rst = pd.to_numeric(df["flag_rst"], errors="coerce").fillna(0).values.astype(int)
        psh = pd.to_numeric(df["flag_psh"], errors="coerce").fillna(0).values.astype(int)
        urg = pd.to_numeric(df["flag_urg"], errors="coerce").fillna(0).values.astype(int)
        flg_cnt = pd.to_numeric(df["flag_count"], errors="coerce").fillna(0).values.astype(int)
        sp = pd.to_numeric(df["src_port"], errors="coerce").fillna(0).values
        enc = pd.to_numeric(df["is_encrypted_port"], errors="coerce").fillna(0).values.astype(int)
        tos = pd.to_numeric(df["tos"], errors="coerce").fillna(0).values
        dcat = pd.to_numeric(df["dst_port_cat_id"], errors="coerce").fillna(3).values.astype(int)
        scat = pd.to_numeric(df["src_port_cat_id"], errors="coerce").fillna(3).values.astype(int)

        is_tiny_syn_or_xmas = ((syn_only == 1) & (bpp <= 64)) | (urg == 1) | (flg_cnt >= 5)

        is_macro_benign = (~is_tiny_syn_or_xmas) & (
            (pkts >= 5)
            | (byts > 500)
            | (dur > 2.0)
            | (fin == 1)
            | (icmp == 1)
            | ((tcp == 1) & (ack == 1) & (bpp >= 54))
            | ((udp == 1) & ((pkts >= 2) | (enc == 1) | (sp <= 1024) | ((bpp >= 52) & (bpp <= 220) & (tos < 192))))
        )

        bpp_b1 = np.where(is_macro_benign, 999, np.where(udp == 1, (bpp // 4).astype(int), (bpp // 2).astype(int)))
        bpp_b2 = np.where(is_macro_benign, 999, (bpp // 8).astype(int))
        pkt_b = np.where(is_macro_benign, 99, np.clip(pkts.astype(int), 1, 4))
        dur_b = np.where(is_macro_benign, 99, np.where(dur <= 0, 0, 1))
        tos_b = np.where(is_macro_benign, 99, (tos // 16).astype(int))
        sp_b1 = np.where(is_macro_benign, 99, np.where(udp == 1, (sp > 1024).astype(int), (sp // 4096).astype(int)))
        sp_b2 = np.where(is_macro_benign, 99, (sp > 1024).astype(int))
        tcp_b = np.where(is_macro_benign, 9, tcp)
        udp_b = np.where(is_macro_benign, 9, udp)
        syn_b = np.where(is_macro_benign, 9, syn_only)
        ack_b = np.where(is_macro_benign, 9, ack)
        rst_b = np.where(is_macro_benign, 9, rst)
        psh_b = np.where(is_macro_benign, 9, psh)
        enc_b = np.where(is_macro_benign, 9, enc)
        dcat_b = np.where(is_macro_benign, 9, dcat)
        scat_b = np.where(is_macro_benign, 9, scat)

        idx = df.index
        k1 = (
            pd.Series(tcp_b, index=idx).astype(str) + "_"
            + pd.Series(udp_b, index=idx).astype(str) + "_"
            + pd.Series(syn_b, index=idx).astype(str) + "_"
            + pd.Series(ack_b, index=idx).astype(str) + "_"
            + pd.Series(rst_b, index=idx).astype(str) + "_"
            + pd.Series(psh_b, index=idx).astype(str) + "_"
            + pd.Series(enc_b, index=idx).astype(str) + "_"
            + pd.Series(dcat_b, index=idx).astype(str) + "_"
            + pd.Series(scat_b, index=idx).astype(str) + "_"
            + pd.Series(pkt_b, index=idx).astype(str) + "_"
            + pd.Series(bpp_b1, index=idx).astype(str) + "_"
            + pd.Series(tos_b, index=idx).astype(str)
        )
        k2 = (
            pd.Series(tcp_b, index=idx).astype(str) + "_"
            + pd.Series(udp_b, index=idx).astype(str) + "_"
            + pd.Series(syn_b, index=idx).astype(str) + "_"
            + pd.Series(ack_b, index=idx).astype(str) + "_"
            + pd.Series(enc_b, index=idx).astype(str) + "_"
            + pd.Series(dcat_b, index=idx).astype(str) + "_"
            + pd.Series(pkt_b, index=idx).astype(str) + "_"
            + pd.Series(bpp_b2, index=idx).astype(str) + "_"
            + pd.Series(dur_b, index=idx).astype(str) + "_"
            + pd.Series(sp_b2, index=idx).astype(str)
        )
        k3 = (
            pd.Series(tcp_b, index=idx).astype(str) + "_"
            + pd.Series(syn_b, index=idx).astype(str) + "_"
            + pd.Series(ack_b, index=idx).astype(str) + "_"
            + pd.Series(dcat_b, index=idx).astype(str) + "_"
            + pd.Series(scat_b, index=idx).astype(str) + "_"
            + pd.Series(sp_b1, index=idx).astype(str) + "_"
            + pd.Series(pkt_b, index=idx).astype(str) + "_"
            + pd.Series(bpp_b1, index=idx).astype(str)
        )
        return k1, k2, k3

    def fit(self, df_benign: pd.DataFrame, sample_weight: Optional[np.ndarray] = None):
        """Fit weighted empirical frequencies strictly on Benign-Only training flows."""
        k1, k2, k3 = self._make_keys(df_benign)
        if sample_weight is None and "flow_weight" in df_benign.columns:
            sample_weight = df_benign["flow_weight"].values.astype(np.float64)
        if sample_weight is not None:
            w = pd.Series(sample_weight, index=df_benign.index, dtype=np.float64)
            self.n_ben = float(max(w.sum(), 1.0))
            self.f1_map = (w.groupby(k1).sum() / self.n_ben).to_dict()
            self.f2_map = (w.groupby(k2).sum() / self.n_ben).to_dict()
            self.f3_map = (w.groupby(k3).sum() / self.n_ben).to_dict()
        else:
            self.n_ben = float(max(len(df_benign), 1))
            self.f1_map = (k1.value_counts() / self.n_ben).to_dict()
            self.f2_map = (k2.value_counts() / self.n_ben).to_dict()
            self.f3_map = (k3.value_counts() / self.n_ben).to_dict()
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        """Transform any DataFrame of flows into the 6D Benign-Calibrated Subspace."""
        k1, k2, k3 = self._make_keys(df)
        p1 = k1.map(self.f1_map).fillna(0.0).values
        p2 = k2.map(self.f2_map).fillna(0.0).values
        p3 = k3.map(self.f3_map).fillna(0.0).values

        pkts = pd.to_numeric(df["packets"], errors="coerce").fillna(1).values.astype(np.float32)
        bpp = pd.to_numeric(df["bytes_per_packet"], errors="coerce").fillna(0).values.astype(np.float32)
        syn_only = pd.to_numeric(df["is_syn_only"], errors="coerce").fillna(0).values.astype(np.float32)
        urg = pd.to_numeric(df["flag_urg"], errors="coerce").fillna(0).values.astype(np.float32)
        flg_cnt = pd.to_numeric(df["flag_count"], errors="coerce").fillna(0).values.astype(np.float32)

        nll1 = -np.log10(p1 + 1e-7).astype(np.float32)
        nll2 = -np.log10(p2 + 1e-7).astype(np.float32)
        nll3 = -np.log10(p3 + 1e-7).astype(np.float32)
        syn_probe = (syn_only * np.clip(85.0 - bpp, 0.0, 45.0) / 45.0 + urg * 2.0 + (flg_cnt >= 5) * 2.0).astype(np.float32)
        bpp_c = (np.clip(85.0 - bpp, 0.0, 45.0) / 45.0).astype(np.float32)
        pkts_c = (np.clip(4.0 - pkts, 0.0, 3.0) / 3.0).astype(np.float32)

        return np.column_stack([nll1, nll2, nll3, syn_probe, bpp_c, pkts_c]).astype(np.float32)

    def transform_single(self, row: dict) -> np.ndarray:
        """Ultra-fast scalar single-flow transform (zero pandas overhead, exact match to transform())."""
        import math

        def _f(k, default=0.0):
            v = row.get(k, default)
            try:
                f = float(v)
                return default if math.isnan(f) else f
            except (TypeError, ValueError):
                return default

        pkts = _f("packets", 1.0)
        byts = _f("bytes", 0.0)
        bpp = _f("bytes_per_packet", 0.0)
        dur = _f("duration_s", 0.0)
        fin = int(_f("flag_fin", 0.0))
        icmp = int(_f("proto_icmp", 0.0))
        tcp = int(_f("proto_tcp", 0.0))
        udp = int(_f("proto_udp", 0.0))
        syn_only = int(_f("is_syn_only", 0.0))
        ack = int(_f("flag_ack", 0.0))
        rst = int(_f("flag_rst", 0.0))
        psh = int(_f("flag_psh", 0.0))
        urg = int(_f("flag_urg", 0.0))
        flg_cnt = int(_f("flag_count", 0.0))
        sp = _f("src_port", 0.0)
        enc = int(_f("is_encrypted_port", 0.0))
        tos = _f("tos", 0.0)
        dcat = int(_f("dst_port_cat_id", 3.0))
        scat = int(_f("src_port_cat_id", 3.0))

        is_tiny = ((syn_only == 1) and (bpp <= 64.0)) or (urg == 1) or (flg_cnt >= 5)
        is_macro = (not is_tiny) and (
            (pkts >= 5.0)
            or (byts > 500.0)
            or (dur > 2.0)
            or (fin == 1)
            or (icmp == 1)
            or (tcp == 1 and ack == 1 and bpp >= 54.0)
            or (udp == 1 and ((pkts >= 2.0) or (enc == 1) or (sp <= 1024.0) or (52.0 <= bpp <= 220.0 and tos < 192.0)))
        )

        if is_macro:
            bpp_b1 = bpp_b2 = 999
            pkt_b = dur_b = tos_b = sp_b1 = sp_b2 = 99
            tcp_b = udp_b = syn_b = ack_b = rst_b = psh_b = enc_b = dcat_b = scat_b = 9
        else:
            bpp_b1 = int(bpp // 4.0) if udp == 1 else int(bpp // 2.0)
            bpp_b2 = int(bpp // 8.0)
            pkt_i = int(pkts)
            pkt_b = 1 if pkt_i < 1 else (4 if pkt_i > 4 else pkt_i)
            dur_b = 0 if dur <= 0.0 else 1
            tos_b = int(tos // 16.0)
            sp_b1 = int(sp > 1024.0) if udp == 1 else int(sp // 4096.0)
            sp_b2 = int(sp > 1024.0)
            tcp_b, udp_b, syn_b, ack_b = tcp, udp, syn_only, ack
            rst_b, psh_b, enc_b, dcat_b, scat_b = rst, psh, enc, dcat, scat

        k1 = f"{tcp_b}_{udp_b}_{syn_b}_{ack_b}_{rst_b}_{psh_b}_{enc_b}_{dcat_b}_{scat_b}_{pkt_b}_{bpp_b1}_{tos_b}"
        k2 = f"{tcp_b}_{udp_b}_{syn_b}_{ack_b}_{enc_b}_{dcat_b}_{pkt_b}_{bpp_b2}_{dur_b}_{sp_b2}"
        k3 = f"{tcp_b}_{syn_b}_{ack_b}_{dcat_b}_{scat_b}_{sp_b1}_{pkt_b}_{bpp_b1}"

        p1 = self.f1_map.get(k1, 0.0)
        p2 = self.f2_map.get(k2, 0.0)
        p3 = self.f3_map.get(k3, 0.0)

        nll1 = -math.log10(p1 + 1e-7)
        nll2 = -math.log10(p2 + 1e-7)
        nll3 = -math.log10(p3 + 1e-7)
        bpp_clip = min(max(85.0 - bpp, 0.0), 45.0) / 45.0
        syn_probe = syn_only * bpp_clip + urg * 2.0 + (2.0 if flg_cnt >= 5 else 0.0)
        pkts_c = min(max(4.0 - pkts, 0.0), 3.0) / 3.0

        return np.array([[nll1, nll2, nll3, syn_probe, bpp_clip, pkts_c]], dtype=np.float32)
