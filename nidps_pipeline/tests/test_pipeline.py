"""
================================================================================
MODULE 6: test_pipeline.py — Live Validation & Full 8.45M Test Verification Suite
================================================================================
Verifies that NIDPSPipeline delivers genuinely accurate, low-FN predictions on:
  1. Real Unseen Future Flows (30 flows across all 6 classes from Days 38-44)
  2. 9 Realistic Synthetic Cyber Scenarios (4 Benign + 4 Known + 1 Anomaly Triage)
  3. Batch vs. Single-Flow Determinism & Dirty VARCHAR/1e-9s Input Resilience
  4. Real-Time Single-Flow & Role-Aware TreeSHAP Latency Benchmark
  5. Full 8,445,450-Flow Future Test Window End-to-End Weighted Batch Verification
================================================================================
"""
import json
import sys
import time
from pathlib import Path

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent.parent)
for _p in (_PROJECT_ROOT, _PIPELINE_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import numpy as np
import pandas as pd

from nidps_pipeline import NIDPSPipeline, preprocess_raw_flows
from config import CLASS_NAMES, DATA_DIR, REPORTS_DIR


def run_live_tests() -> dict:
    print("=" * 76)
    print("  LIVE REALITY-CHECK & FULL 8,445,450-FLOW TEST SUITE — NIDPSPipeline")
    print("=" * 76)

    pipe = NIDPSPipeline(enable_xai=True)
    test_df = pd.read_parquet(DATA_DIR / "test.parquet")
    w_te = test_df["flow_weight"].values.astype(np.float64) if "flow_weight" in test_df.columns else np.ones(len(test_df))
    tot_test_flows = int(round(w_te.sum()))

    # ------------------------------------------------------------------
    # Test 1: Real Unseen Future Test Flows (5 per class = 30 flows)
    # ------------------------------------------------------------------
    print("\n[TEST 1] Real Unseen Future Flows (Days 38-44) — 5 flows per class (30 total)")
    attack_test_path = DATA_DIR / "attack_test.parquet"
    attack_test_df = pd.read_parquet(attack_test_path) if attack_test_path.is_file() else None
    real_cases = []
    bin_correct = 0
    mc_correct = 0
    for cid in range(6):
        cname = CLASS_NAMES[cid]
        src_df = attack_test_df if (cid > 0 and attack_test_df is not None) else test_df
        sub = src_df[src_df["label_multiclass"] == cid].sample(n=5, random_state=100 + cid)
        for _, row in sub.iterrows():
            flow_dict = row.to_dict()
            pred = pipe.predict_flow(flow_dict)
            true_bin = int(row["label_binary"])
            pred_bin = 0 if pred["verdict"] == "BENIGN" else 1
            b_ok = (true_bin == pred_bin)
            m_ok = (cid == pred["predicted_class_id"])
            bin_correct += int(b_ok)
            mc_correct += int(m_ok)
            real_cases.append({
                "true_class": cname,
                "true_binary": true_bin,
                "pred_verdict": pred["verdict"],
                "pred_class": pred["predicted_class"],
                "attack_prob": pred["attack_probability"],
                "anomaly_score": pred["anomaly_score"],
                "mitre_id": pred["mitre_attack"]["technique_id"],
                "ips_action": pred["ips_action"],
                "binary_pass": b_ok,
                "multiclass_pass": m_ok,
            })
        cls_bin_ok = sum(1 for r in real_cases[-5:] if r["binary_pass"])
        cls_mc_ok = sum(1 for r in real_cases[-5:] if r["multiclass_pass"])
        print(f"  Class {cid} ({cname:16s}): Binary={cls_bin_ok}/5 | Multiclass={cls_mc_ok}/5")

    print(f"  -> Overall Real-Flow Spot Check: Binary={bin_correct}/30 ({bin_correct/30*100:.1f}%), Multiclass={mc_correct}/30 ({mc_correct/30*100:.1f}%)")

    # ------------------------------------------------------------------
    # Test 2: 9 Synthetic SOC Scenarios (Benign + Known Attacks + Anomaly Triage)
    # ------------------------------------------------------------------
    print("\n[TEST 2] 9 Synthetic SOC Scenarios & Benign Edge-Case Safety")
    synthetic_scenarios = [
        {
            "scenario": "Benign HTTPS Web Browsing (Google/Cloudflare)",
            "expected_binary": 0,
            "flow": {
                "src_ip": "10.0.1.25", "duration_s": 3.8, "bytes": 48500, "packets": 42,
                "bytes_per_packet": 1154.7, "tos": 0, "proto_tcp": 1, "proto_udp": 0, "proto_icmp": 0,
                "flag_syn": 1, "flag_ack": 1, "flag_fin": 1, "flag_rst": 0, "flag_psh": 1, "flag_urg": 0,
                "flag_count": 4, "is_syn_only": 0, "is_encrypted_port": 1,
                "src_port": 52410, "dst_port": 443,
                "src_port_category": "ephemeral", "dst_port_category": "well_known", "flow_duration_class": "medium",
            },
        },
        {
            "scenario": "Benign DNS Lookup (UDP Port 53)",
            "expected_binary": 0,
            "flow": {
                "src_ip": "10.0.1.40", "duration_s": 0.04, "bytes": 240, "packets": 2,
                "bytes_per_packet": 120.0, "tos": 0, "proto_tcp": 0, "proto_udp": 1, "proto_icmp": 0,
                "flag_syn": 0, "flag_ack": 0, "flag_fin": 0, "flag_rst": 0, "flag_psh": 0, "flag_urg": 0,
                "flag_count": 0, "is_syn_only": 0, "is_encrypted_port": 0,
                "src_port": 55120, "dst_port": 53,
                "src_port_category": "ephemeral", "dst_port_category": "well_known", "flow_duration_class": "short",
            },
        },
        {
            "scenario": "Benign Large Video/CDN Download (High Volume)",
            "expected_binary": 0,
            "flow": {
                "src_ip": "10.0.2.15", "duration_s": 18.5, "bytes": 1250000, "packets": 920,
                "bytes_per_packet": 1358.7, "tos": 0, "proto_tcp": 1, "proto_udp": 0, "proto_icmp": 0,
                "flag_syn": 1, "flag_ack": 1, "flag_fin": 1, "flag_rst": 0, "flag_psh": 1, "flag_urg": 0,
                "flag_count": 4, "is_syn_only": 0, "is_encrypted_port": 1,
                "src_port": 49812, "dst_port": 443,
                "src_port_category": "ephemeral", "dst_port_category": "well_known", "flow_duration_class": "long",
            },
        },
        {
            "scenario": "Benign ICMP Ping Diagnostic",
            "expected_binary": 0,
            "flow": {
                "src_ip": "10.0.1.10", "duration_s": 1.0, "bytes": 168, "packets": 2,
                "bytes_per_packet": 84.0, "tos": 0, "proto_tcp": 0, "proto_udp": 0, "proto_icmp": 1,
                "flag_syn": 0, "flag_ack": 0, "flag_fin": 0, "flag_rst": 0, "flag_psh": 0, "flag_urg": 0,
                "flag_count": 0, "is_syn_only": 0, "is_encrypted_port": 0,
                "src_port": 0, "dst_port": 0,
                "src_port_category": "well_known", "dst_port_category": "well_known", "flow_duration_class": "medium",
            },
        },
        {
            "scenario": "Reconnaissance: Instant TCP SYN Port Scan",
            "expected_binary": 1,
            "flow": {
                "src_ip": "185.220.101.4", "duration_s": 0.0, "bytes": 44, "packets": 1,
                "bytes_per_packet": 44.0, "tos": 0, "proto_tcp": 1, "proto_udp": 0, "proto_icmp": 0,
                "flag_syn": 1, "flag_ack": 0, "flag_fin": 0, "flag_rst": 0, "flag_psh": 0, "flag_urg": 0,
                "flag_count": 1, "is_syn_only": 1, "is_encrypted_port": 0,
                "src_port": 44123, "dst_port": 8081,
                "src_port_category": "registered", "dst_port_category": "registered", "flow_duration_class": "instant",
            },
        },
        {
            "scenario": "Brute-Force: SSH Credential Probe (Encrypted Port)",
            "expected_binary": 1,
            "flow": {
                "src_ip": "91.240.118.22", "duration_s": 0.0, "bytes": 48, "packets": 1,
                "bytes_per_packet": 48.0, "tos": 0, "proto_tcp": 1, "proto_udp": 0, "proto_icmp": 0,
                "flag_syn": 1, "flag_ack": 0, "flag_fin": 0, "flag_rst": 0, "flag_psh": 0, "flag_urg": 0,
                "flag_count": 1, "is_syn_only": 1, "is_encrypted_port": 1,
                "src_port": 51920, "dst_port": 22,
                "src_port_category": "ephemeral", "dst_port_category": "well_known", "flow_duration_class": "instant",
            },
        },
        {
            "scenario": "Web-Attack: HTTP/HTTPS Exploit Probe (SYN Tiny Payload)",
            "expected_binary": 1,
            "flow": {
                "src_ip": "45.155.205.88", "duration_s": 0.0, "bytes": 44, "packets": 1,
                "bytes_per_packet": 44.0, "tos": 0, "proto_tcp": 1, "proto_udp": 0, "proto_icmp": 0,
                "flag_syn": 1, "flag_ack": 0, "flag_fin": 0, "flag_rst": 0, "flag_psh": 0, "flag_urg": 0,
                "flag_count": 1, "is_syn_only": 1, "is_encrypted_port": 1,
                "src_port": 60928, "dst_port": 443,
                "src_port_category": "ephemeral", "dst_port_category": "well_known", "flow_duration_class": "instant",
            },
        },
        {
            "scenario": "Lateral Movement: SMB Port-445 RST Probe",
            "expected_binary": 1,
            "flow": {
                "src_ip": "192.168.50.99", "duration_s": 0.0, "bytes": 40, "packets": 1,
                "bytes_per_packet": 40.0, "tos": 0, "proto_tcp": 1, "proto_udp": 0, "proto_icmp": 0,
                "flag_syn": 0, "flag_ack": 0, "flag_fin": 0, "flag_rst": 1, "flag_psh": 0, "flag_urg": 0,
                "flag_count": 1, "is_syn_only": 0, "is_encrypted_port": 0,
                "src_port": 53111, "dst_port": 445,
                "src_port_category": "ephemeral", "dst_port_category": "well_known", "flow_duration_class": "instant",
            },
        },
        {
            "scenario": "Behavioral Anomaly / Xmas-like Flags (All 6 TCP Flags + URG)",
            "expected_binary": None,
            "flow": {
                "src_ip": "198.51.100.77", "duration_s": 0.0, "bytes": 60, "packets": 1,
                "bytes_per_packet": 60.0, "tos": 0, "proto_tcp": 1, "proto_udp": 0, "proto_icmp": 0,
                "flag_syn": 1, "flag_ack": 1, "flag_fin": 1, "flag_rst": 1, "flag_psh": 1, "flag_urg": 1,
                "flag_count": 6, "is_syn_only": 0, "is_encrypted_port": 0,
                "src_port": 61234, "dst_port": 9999,
                "src_port_category": "ephemeral", "dst_port_category": "registered", "flow_duration_class": "instant",
            },
        },
    ]

    synth_results = []
    synth_pass = 0
    for sc in synthetic_scenarios:
        pred = pipe.predict_flow(sc["flow"])
        expected_binary = sc["expected_binary"]
        if expected_binary is None:
            ok = (
                pred["verdict"] != "ZERODAY_ANOMALY"
                and pred["ips_action_mode"] == "ADVISORY_ONLY"
                and pred["manual_approval_required"] is True
            )
            expected = "ANOMALY TRIAGE ONLY"
        else:
            pred_bin = 0 if pred["verdict"] == "BENIGN" else 1
            ok = pred_bin == expected_binary
            expected = "BENIGN" if expected_binary == 0 else "ATTACK"
        synth_pass += int(ok)
        synth_results.append({
            "scenario": sc["scenario"],
            "expected": expected,
            "verdict": pred["verdict"],
            "pred_class": pred["predicted_class"],
            "attack_prob": pred["attack_probability"],
            "anomaly_score": pred["anomaly_score"],
            "ips_action": pred["ips_action"],
            "passed": ok,
        })
        status = "PASS" if ok else "FAIL"
        print(
            f"  [{status}] {sc['scenario']:52s} -> {pred['verdict']:15s} "
            f"(cls={pred['predicted_class']:16s}, P={pred['attack_probability']:.4f}, Iso={pred['anomaly_score']:.4f})"
        )

    print(f"  -> Synthetic Reality Check: {synth_pass}/{len(synthetic_scenarios)} PASSED!")

    # ------------------------------------------------------------------
    # Test 3: Dirty Input Resilience & Batch == Single Consistency
    # ------------------------------------------------------------------
    print("\n[TEST 3] Batch vs Single Consistency & Dirty VARCHAR Input Resilience")
    sample_50 = test_df.sample(n=50, random_state=77).reset_index(drop=True)
    batch_res = pipe.predict_batch(sample_50)
    mismatches = 0
    for i in range(50):
        single_res = pipe.predict_flow(sample_50.iloc[i].to_dict())
        if single_res["verdict"] != batch_res.iloc[i]["verdict"] or single_res["predicted_class"] != batch_res.iloc[i]["predicted_class"]:
            mismatches += 1

    dirty_flow = {
        "src_ip": "deadbeef1234", "duration_s": 1e-9, "bytes": "44", "packets": "1",
        "proto_tcp": 1, "flag_syn": 1, "flag_count": 1, "is_syn_only": 1, "src_port": 41234, "dst_port": 23,
    }
    dirty_pred = pipe.predict_flow(dirty_flow)
    dirty_ok = (dirty_pred["verdict"] == "KNOWN_ATTACK")
    assert dirty_pred["manual_approval_required"] is True
    assert dirty_pred["ips_action_mode"] == "ADVISORY_ONLY"
    print(f"  -> Batch vs Single Consistency (50 flows): {50 - mismatches}/50 exact match")
    print(f"  -> Dirty VARCHAR + 1e-9s Nanosecond Bug Resilience: {'PASS' if dirty_ok else 'FAIL'} ({dirty_pred['verdict']}, P={dirty_pred['attack_probability']:.4f})")

    # ------------------------------------------------------------------
    # Test 4: Real-Time Latency Benchmark
    # ------------------------------------------------------------------
    print("\n[TEST 4] Real-Time Single-Flow & Role-Aware XAI Latency Benchmark")
    bench_flows = [sample_50.iloc[i].to_dict() for i in range(25)]
    # Warmup JIT/CPU caches before timing
    pipe.predict_flow(bench_flows[0])
    pipe.explain_flow(bench_flows[0], role="tier1")
    pipe.explain_flow(bench_flows[0], role="tier2")

    t0 = time.perf_counter()
    for f in bench_flows:
        pipe.predict_flow(f)
    avg_pred_ms = (time.perf_counter() - t0) / len(bench_flows) * 1000.0

    t0 = time.perf_counter()
    for f in bench_flows[:10]:
        pipe.explain_flow(f, role="tier1")
    avg_t1_ms = (time.perf_counter() - t0) / 10 * 1000.0

    t0 = time.perf_counter()
    for f in bench_flows[:10]:
        pipe.explain_flow(f, role="tier2")
    avg_t2_ms = (time.perf_counter() - t0) / 10 * 1000.0

    print(f"  -> Avg Single-Flow Hybrid Prediction: {avg_pred_ms:.2f} ms")
    print(f"  -> Avg Tier-1 Role-Aware TreeSHAP:    {avg_t1_ms:.2f} ms")
    print(f"  -> Avg Tier-2 Role-Aware TreeSHAP:    {avg_t2_ms:.2f} ms")

    # ------------------------------------------------------------------
    # Test 5: Full 8,445,450-Flow Future Test Window Batch Verification
    # ------------------------------------------------------------------
    print(f"\n[TEST 5] Full {tot_test_flows:,}-Flow Future Test Window End-to-End Batch Verification")
    t0 = time.perf_counter()
    full_batch = pipe.predict_batch(test_df)
    full_sec = time.perf_counter() - t0
    pred_bin_all = (full_batch["verdict"] != "BENIGN").astype(int).values
    true_bin_all = test_df["label_binary"].values.astype(int)
    known_only_bin = (full_batch["verdict"] == "KNOWN_ATTACK").astype(int).values

    from sklearn.metrics import accuracy_score, f1_score, recall_score
    e2e_known_acc = float(accuracy_score(true_bin_all, known_only_bin, sample_weight=w_te))
    e2e_known_f1 = float(f1_score(true_bin_all, known_only_bin, sample_weight=w_te))
    e2e_hyb_acc = float(accuracy_score(true_bin_all, pred_bin_all, sample_weight=w_te))
    e2e_hyb_rec = float(recall_score(true_bin_all, pred_bin_all, sample_weight=w_te))
    e2e_row_tput = len(test_df) / max(full_sec, 1e-6)
    e2e_tput = tot_test_flows / max(full_sec, 1e-6)
    print(f"  -> End-to-End Batch ({tot_test_flows:,} flows / {len(test_df):,} unique rows in {full_sec:.2f}s = {e2e_row_tput:,.0f} rows/s | {e2e_tput:,.0f} represented flows/s):")
    print(f"     Known-Stage Accuracy={e2e_known_acc*100:.3f}%, F1={e2e_known_f1*100:.3f}%")
    print(f"     Hybrid-Stage Accuracy={e2e_hyb_acc*100:.3f}%, Recall={e2e_hyb_rec*100:.3f}%")

    # ------------------------------------------------------------------
    # Test 6: Behavioral-Anomaly / Benign Consistency, IPS Sanitization & Edge Cases
    # ------------------------------------------------------------------
    print("\n[TEST 6] Behavioral-Anomaly/Benign Consistency, IPS Sanitization & Edge-Case Guards")
    xmas_flow = synthetic_scenarios[-1]["flow"]
    xmas_t1 = pipe.explain_flow(xmas_flow, role="tier1")
    xmas_t2 = pipe.explain_flow(xmas_flow, role="tier2")
    assert xmas_t1["verdict"] != "ZERODAY_ANOMALY"
    assert xmas_t2["ips_action_mode"] == "ADVISORY_ONLY"
    assert xmas_t2["manual_approval_required"] is True
    assert xmas_t2["ips_prevention_rules"]["mode"] == "ADVISORY_ONLY"
    if xmas_t1["verdict"] == "BEHAVIORAL_ANOMALY":
        assert xmas_t1["confidence_pct"] is None
        assert xmas_t1["recommended_ips_action"] == "REVIEW_BEHAVIORAL_ANOMALY"
        assert "No automatic block" in xmas_t2["ips_prevention_rules"]["iptables"]

    benign_flow = synthetic_scenarios[0]["flow"]
    ben_t1 = pipe.explain_flow(benign_flow, role="tier1")
    ben_t2 = pipe.explain_flow(benign_flow, role="tier2")
    assert ben_t1["verdict"] == "BENIGN" and ben_t1["confidence_pct"] > 90.0, (
        f"Expected benign confidence > 90%, got {ben_t1['confidence_pct']}"
    )
    assert "Primary attack driver" not in ben_t2["counterfactual_insight"], (
        f"Benign counterfactual should not claim attack driver: {ben_t2['counterfactual_insight']}"
    )

    inj_flow = dict(synthetic_scenarios[4]["flow"], src_ip="1.2.3.4; rm -rf /", dst_port="80; id")
    inj_t2 = pipe.explain_flow(inj_flow, role="tier2")
    ipt_rule = inj_t2["ips_prevention_rules"]["iptables"]
    sur_rule = inj_t2["ips_prevention_rules"]["suricata"]
    assert "<SRC_IP>" in ipt_rule and "rm -rf" not in ipt_rule, f"IP injection not sanitized: {ipt_rule}"
    assert "<SRC_IP>" in sur_rule and "any" in sur_rule and "; id" not in sur_rule, f"Suricata injection not sanitized: {sur_rule}"

    edge_proc = preprocess_raw_flows(pd.DataFrame([{"duration_s": 0.0, "bytes": 0, "packets": 0, "flag_syn": 1}]))
    assert not edge_proc.isna().any().any(), "Preprocessed edge flow contains NaN"
    assert int(edge_proc["flag_count"].iloc[0]) == 1 and int(edge_proc["is_syn_only"].iloc[0]) == 1
    assert int(edge_proc["is_single_packet"].iloc[0]) == 0

    assert synth_pass == len(synthetic_scenarios), f"Synthetic scenarios failed: {synth_pass}/{len(synthetic_scenarios)}"
    assert mismatches == 0, f"Batch vs single mismatches: {mismatches}"
    assert dirty_ok, "Dirty VARCHAR + nanosecond duration test failed"
    print("  -> All XAI, IPS sanitization, edge-case, and pipeline assertions PASSED!")

    summary = {
        "real_flow_spot_check": {
            "total": len(real_cases),
            "binary_correct": bin_correct,
            "binary_pct": round(bin_correct / len(real_cases) * 100.0, 2),
            "multiclass_correct": mc_correct,
            "multiclass_pct": round(mc_correct / len(real_cases) * 100.0, 2),
            "cases": real_cases,
        },
        "synthetic_scenarios": {
            "total": len(synth_results),
            "passed": synth_pass,
            "results": synth_results,
        },
        "consistency_and_resilience": {
            "batch_vs_single_matches": 50 - mismatches,
            "batch_vs_single_total": 50,
            "dirty_varchar_nanosec_passed": dirty_ok,
            "dirty_input_verdict": dirty_pred["verdict"],
            "dirty_input_prob": dirty_pred["attack_probability"],
            "xai_behavioral_anomaly_semantics_passed": True,
            "ips_rule_sanitization_passed": True,
        },
        "latency_ms": {
            "single_flow_predict_ms": round(avg_pred_ms, 2),
            "tier1_xai_ms": round(avg_t1_ms, 2),
            "tier2_xai_ms": round(avg_t2_ms, 2),
            "full_test_batch_sec": round(full_sec, 2),
            "full_test_row_throughput_per_sec": round(e2e_row_tput, 1),
            "full_test_represented_flow_throughput_per_sec": round(e2e_tput, 1),
        },
        "e2e_full_test_verification": {
            "total_test_flows": tot_test_flows,
            "known_stage_accuracy": round(e2e_known_acc, 6),
            "known_stage_f1": round(e2e_known_f1, 6),
            "hybrid_stage_accuracy": round(e2e_hyb_acc, 6),
            "hybrid_stage_recall": round(e2e_hyb_rec, 6),
        },
    }

    out_path = REPORTS_DIR / "live_validation_results.json"
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n[LiveTest] Saved full live validation evidence -> {out_path}")
    return summary


if __name__ == "__main__":
    run_live_tests()
