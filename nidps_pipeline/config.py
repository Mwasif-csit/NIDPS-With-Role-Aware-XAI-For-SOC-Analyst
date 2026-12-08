"""
================================================================================
MODULE 1: config.py — Central Configuration & Single Source of Truth
================================================================================
HOW TO MODIFY IN THE FUTURE:
  - To change dataset or output locations -> Edit Section 1 (Paths).
  - To change chronological date boundaries -> Edit Section 2 (Temporal Split).
  - To add or remove ML features           -> Edit Section 3 (Feature Lists).
  - To change MITRE ATT&CK or IPS actions  -> Edit Section 4 (MITRE Mapping).
  - To change Tier-1 SOC XAI categories    -> Edit Section 5 (XAI Feature Groups).
================================================================================
"""
from pathlib import Path

# ==============================================================================
# 1. DIRECTORY PATHS (Portable: Relative to this folder, works on any PC)
# ==============================================================================
PIPELINE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PIPELINE_DIR.parent
RAW_PARQUET_PATH = PROJECT_ROOT / "apex_ids2026_hc_subset" / "apex_ids2026_hc_subset.parquet"

DATA_DIR = PIPELINE_DIR / "data"
MODELS_DIR = PIPELINE_DIR / "models"
REPORTS_DIR = PIPELINE_DIR / "reports"
FIGURES_DIR = REPORTS_DIR / "figures"
SURICATA_DIR = PIPELINE_DIR / "suricata"
INGESTION_DIR = PIPELINE_DIR / "ingestion"
INFERENCE_DIR = PIPELINE_DIR / "inference"
FUSION_DIR = PIPELINE_DIR / "fusion"
XAI_DIR = PIPELINE_DIR / "xai"
SOC_DASHBOARD_DIR = PIPELINE_DIR / "soc_dashboard"
SURICATA_CONFIG_PATH = SURICATA_DIR / "suricata_nidps.yaml"
SURICATA_RULES_DIR = SURICATA_DIR / "rules"
SURICATA_DYNAMIC_RULES_PATH = SURICATA_RULES_DIR / "ml_dynamic.rules"
SURICATA_LOG_DIR = SURICATA_DIR / "logs"
SURICATA_EVE_PATH = SURICATA_LOG_DIR / "eve.json"
SURICATA_ML_SID_MIN = 9001000
SURICATA_ML_SID_MAX = 9001099
ENCRYPTED_PORTS = frozenset({22, 443, 465, 587, 636, 853, 989, 990, 992, 993, 995, 8443})

for _folder in (DATA_DIR, MODELS_DIR, REPORTS_DIR, FIGURES_DIR, SURICATA_DIR, SURICATA_RULES_DIR, SURICATA_LOG_DIR):
    _folder.mkdir(parents=True, exist_ok=True)

# ==============================================================================
# 2. CHRONOLOGICAL TEMPORAL SPLIT BOUNDARIES (Full 69,107,018 Flows / 44 Days)
# ==============================================================================
# Train Window      : Days 1-30  (2026-06-21 to 2026-07-20) -> 50,067,321 flows
# Validation Window : Days 31-37 (2026-07-21 to 2026-07-27) -> 10,594,247 flows
# Future Test Window: Days 38-44 (2026-07-28 to 2026-08-03) ->  8,445,450 flows
TRAIN_END_DATE = "2026-07-20"
VAL_END_DATE = "2026-07-27"
RANDOM_SEED = 42
MODEL_SKLEARN_VERSION = "1.9.1"

# ==============================================================================
# 3. FEATURE SCHEMA (Direct label/identity fields excluded; port context retained)
# ==============================================================================
# Excluded Leakage Vectors:
#   1. Zeek Honeypot DPI: iat_mean, iat_std, iat_cv, payload_entropy, dns_query, zeek_available
#   2. Ground-Truth Meta: label, type, confidence, evidence_source, attack_type, attack_category, mitre_*
#   3. Spatial IP Hashes: src_ip, dst_ip, flow_file, flow_start, date, behavioral_flags
#   4. Enrichment Leaks : threat_intel_score, country
#   5. Direct Port ID   : raw dst_port (coarse port-derived features remain in Track A)

CORE_BEHAVIORAL_FEATURES = [
    "duration_s",
    "bytes",
    "packets",
    "bytes_per_sec",
    "packets_per_sec",
    "bytes_per_packet",
    "tos",
    "proto_tcp",
    "proto_udp",
    "proto_icmp",
    "flag_syn",
    "flag_ack",
    "flag_fin",
    "flag_rst",
    "flag_psh",
    "flag_urg",
    "flag_count",
    "is_syn_only",
    "is_encrypted_port",
    "log_bytes",
    "log_packets",
    "log_duration",
]

DERIVED_BEHAVIORAL_FEATURES = [
    "log_bytes_per_sec",
    "log_packets_per_sec",
    "syn_ack_ratio",
    "rst_flag_ratio",
    "psh_flag_ratio",
    "is_zero_duration",
    "is_single_packet",
]

# Track B: Strict Port-Ablated Pure Behavioral (28 Features — Zero Port Info)
BEHAVIORAL_ONLY_FEATURES = [
    f for f in (CORE_BEHAVIORAL_FEATURES + DERIVED_BEHAVIORAL_FEATURES)
    if f != "is_encrypted_port"
]

# Track A: Operational Layer-4 Behavioral (33 Features — Excludes raw dst_port)
OPERATIONAL_EXTRA_FEATURES = [
    "src_port",
    "src_port_cat_id",
    "dst_port_cat_id",
    "duration_class_id",
]
OPERATIONAL_FEATURES = CORE_BEHAVIORAL_FEATURES + DERIVED_BEHAVIORAL_FEATURES + OPERATIONAL_EXTRA_FEATURES

# ==============================================================================
# 3B. 5-CLASS ATTACK-ONLY MODEL 1B SCHEMA (Window Behavioral + Service Groups)
# ==============================================================================
AUTH_REMOTE_PORTS = frozenset({21, 22, 23, 1433, 1521, 3306, 3389, 5432, 5900})
WEB_SERVICE_PORTS = frozenset({80, 443, 8080, 8443, 8090})
MAIL_CACHE_DB_PORTS = frozenset({25, 110, 143, 587, 6379, 11211, 27017})
SMB_LATERAL_PORTS = frozenset({135, 139, 389, 445, 636, 3268, 3269, 5985, 5986})

MULTICLASS_WINDOW_FEATURES = [
    "src_flows_60s",
    "src_unique_dst_ports_60s",
    "src_unique_dst_ips_60s",
    "src_port_diversity_ratio_60s",
    "src_same_dport_flows_60s",
    "src_dst_pair_flows_60s",
    "src_syn_only_ratio_60s",
    "src_bytes_std_60s",
]

MULTICLASS_SERVICE_FEATURES = [
    "is_auth_remote_port",
    "is_web_port",
    "is_mail_cache_db_port",
    "is_smb_lateral_port",
]

# Track B Ablation (41 Features: 33 base + 8 causal 60s host-window behavioral, zero service flags)
BEHAVIORAL_MULTICLASS_FEATURES = OPERATIONAL_FEATURES + MULTICLASS_WINDOW_FEATURES
# Track A Operational Model 1B (45 Features: 33 base + 8 window + 4 broad IANA service groups)
OPERATIONAL_MULTICLASS_FEATURES = (
    OPERATIONAL_FEATURES + MULTICLASS_WINDOW_FEATURES + MULTICLASS_SERVICE_FEATURES
)

# Baseline 19 Features for Isolation Forest (Before BenignSubspaceTransformer Upgrade)
ISOFOREST_FEATURES = [
    "log_duration",
    "log_bytes",
    "log_packets",
    "log_bytes_per_sec",
    "log_packets_per_sec",
    "bytes_per_packet",
    "proto_tcp",
    "proto_udp",
    "proto_icmp",
    "flag_syn",
    "flag_ack",
    "flag_fin",
    "flag_rst",
    "flag_psh",
    "flag_count",
    "is_syn_only",
    "is_encrypted_port",
    "is_zero_duration",
    "is_single_packet",
]

# ==============================================================================
# 4. MULTICLASS TAXONOMY & MITRE ATT&CK MAPPING
# ==============================================================================
CLASS_NAMES = {
    0: "benign",
    1: "reconnaissance",
    2: "brute-force",
    3: "web-attack",
    4: "service-probe",
    5: "lateral-movement",
}

ATTACK_CLASS_IDS = [1, 2, 3, 4, 5]
ATTACK_CLASS_NAMES = [CLASS_NAMES[i] for i in ATTACK_CLASS_IDS]
ATTACK_ML_CLASS_IDS = [1, 2, 3, 4]
ATTACK_ML_CLASS_NAMES = [CLASS_NAMES[i] for i in ATTACK_ML_CLASS_IDS]

MITRE_MAPPING = {
    "benign": {
        "tactic": "None",
        "technique_id": "N/A",
        "technique_name": "Normal Authorized Traffic",
        "severity": "INFO",
        "ips_action": "ALLOW",
    },
    "reconnaissance": {
        "tactic": "Discovery (TA0007)",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "severity": "MEDIUM",
        "ips_action": "RATE_LIMIT_AND_LOG",
    },
    "brute-force": {
        "tactic": "Credential Access (TA0006)",
        "technique_id": "T1110 / T1110.001",
        "technique_name": "Brute Force / Password Guessing",
        "severity": "HIGH",
        "ips_action": "TEMP_BLOCK_SRC_IP_1H",
    },
    "web-attack": {
        "tactic": "Initial Access (TA0001)",
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "severity": "HIGH",
        "ips_action": "BLOCK_SRC_IP_AND_WAF_ALERT",
    },
    "service-probe": {
        "tactic": "Discovery (TA0007)",
        "technique_id": "T1046",
        "technique_name": "Exposed Service Probing (DB/Mail/Cache)",
        "severity": "MEDIUM",
        "ips_action": "RATE_LIMIT_AND_ALERT",
    },
    "lateral-movement": {
        "tactic": "Lateral Movement (TA0008)",
        "technique_id": "T1021.002",
        "technique_name": "Remote Services: SMB/Windows Admin Shares",
        "severity": "CRITICAL",
        "ips_action": "IMMEDIATE_BLOCK_AND_ISOLATE_SUBNET",
    },
    "behavioral-anomaly": {
        "tactic": "Unknown",
        "technique_id": "N/A",
        "technique_name": "Out-of-Distribution Behavioral Anomaly",
        "severity": "INFO",
        "ips_action": "REVIEW_BEHAVIORAL_ANOMALY",
    },
    "unclassified-known-attack": {
        "tactic": "Unknown Attack Tactic (Tier-2 Triage)",
        "technique_id": "N/A",
        "technique_name": "Low-Confidence Known Attack (Requires Analyst Classification)",
        "severity": "HIGH",
        "ips_action": "ESCALATE_TIER2_ATTACK_TRIAGE",
    },
}

# ==============================================================================
# 5. ROLE-AWARE XAI FEATURE GROUPS & PLAIN-ENGLISH DESCRIPTIONS
# ==============================================================================
XAI_FEATURE_GROUPS = {
    "TCP Handshake & Flag Anomalies": [
        "flag_syn", "flag_ack", "flag_fin", "flag_rst", "flag_psh", "flag_urg",
        "flag_count", "is_syn_only", "syn_ack_ratio", "rst_flag_ratio", "psh_flag_ratio",
    ],
    "Packet & Byte Volume Profile": [
        "bytes", "packets", "bytes_per_packet", "log_bytes", "log_packets", "is_single_packet",
    ],
    "Flow Timing & Burst Rate": [
        "duration_s", "log_duration", "bytes_per_sec", "packets_per_sec",
        "log_bytes_per_sec", "log_packets_per_sec", "is_zero_duration", "duration_class_id",
    ],
    "Protocol & Port Context": [
        "proto_tcp", "proto_udp", "proto_icmp", "tos", "is_encrypted_port",
        "src_port", "src_port_cat_id", "dst_port_cat_id",
    ],
    "Host 60s Behavioral Window": list(MULTICLASS_WINDOW_FEATURES),
    "Service-Group Port Context": list(MULTICLASS_SERVICE_FEATURES),
}

FEATURE_HUMAN_DESCRIPTIONS = {
    "is_syn_only": "SYN-only TCP probe (no handshake completion)",
    "flag_syn": "TCP SYN flag active",
    "flag_ack": "TCP ACK flag (established session indicator)",
    "flag_fin": "TCP FIN flag (graceful teardown)",
    "flag_rst": "TCP RST flag (abrupt reset / SMB lateral probe)",
    "flag_psh": "TCP PSH flag (active payload push)",
    "flag_urg": "TCP URG flag (rare/anomalous scan flag)",
    "flag_count": "Number of active TCP control flags",
    "syn_ack_ratio": "SYN-to-ACK flag dominance ratio",
    "rst_flag_ratio": "RST proportion of active flags",
    "psh_flag_ratio": "PSH proportion of active flags",
    "bytes": "Total flow volume in bytes",
    "packets": "Total packets in flow",
    "bytes_per_packet": "Average payload size per packet",
    "log_bytes": "Log-scaled byte volume",
    "log_packets": "Log-scaled packet count",
    "is_single_packet": "Single-packet probe flow",
    "duration_s": "Flow duration in seconds",
    "log_duration": "Log-scaled flow duration",
    "bytes_per_sec": "Sanitized throughput (bytes/sec)",
    "packets_per_sec": "Sanitized packet rate (pkts/sec)",
    "log_bytes_per_sec": "Log-scaled throughput",
    "log_packets_per_sec": "Log-scaled packet rate",
    "is_zero_duration": "Instantaneous (0s) micro-burst flow",
    "proto_tcp": "TCP transport protocol",
    "proto_udp": "UDP transport protocol",
    "proto_icmp": "ICMP control protocol",
    "tos": "IP Type-of-Service / DSCP byte",
    "is_encrypted_port": "Encrypted service port indicator (TLS/SSH/HTTPS)",
    "src_port": "Source ephemeral/service port number",
    "src_port_cat_id": "Source port range category",
    "dst_port_cat_id": "Destination port range category",
    "duration_class_id": "Flow duration tier category",
    "src_flows_60s": "Total flows from source IP in past 60s",
    "src_unique_dst_ports_60s": "Unique destination ports contacted by source IP in past 60s",
    "src_unique_dst_ips_60s": "Unique destination IPs contacted by source IP in past 60s",
    "src_port_diversity_ratio_60s": "Destination port diversity ratio for source IP in past 60s",
    "src_same_dport_flows_60s": "Repeated flows to same destination port by source IP in past 60s",
    "src_dst_pair_flows_60s": "Repeated flows between same source-destination IP pair in past 60s",
    "src_syn_only_ratio_60s": "SYN-only flow ratio for source IP in past 60s",
    "src_bytes_std_60s": "Byte volume standard deviation for source IP in past 60s",
    "is_auth_remote_port": "Authentication/remote-access service port group (SSH/FTP/RDP/VNC/SQL)",
    "is_web_port": "Web application service port group (HTTP/HTTPS/8080/8443)",
    "is_mail_cache_db_port": "Mail/cache/NoSQL service port group (SMTP/IMAP/POP3/Redis/Mongo)",
    "is_smb_lateral_port": "Windows lateral-movement service port group (SMB/NetBIOS/RPC)",
}
