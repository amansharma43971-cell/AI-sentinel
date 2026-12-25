"""CICFlowMeter-compatible feature definitions, aliasing, and label normalization."""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

# Numerical features present in CIC-IDS2017 / CICFlowMeter exports
NUMERIC_FEATURES: List[str] = [
    "dst_port",
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_length_fwd_packets",
    "total_length_bwd_packets",
    "fwd_packet_length_mean",
    "bwd_packet_length_mean",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "flow_iat_mean",
    "flow_iat_std",
    "fwd_iat_mean",
    "syn_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "ack_flag_count",
    "packet_length_mean",
    "packet_length_std",
    "init_win_bytes_forward",
]

CATEGORICAL_FEATURES: List[str] = ["protocol"]

ALL_MODEL_FEATURES: List[str] = NUMERIC_FEATURES + CATEGORICAL_FEATURES

METADATA_COLUMNS: List[str] = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol"]

LABEL_COLUMN_CANDIDATES: List[str] = ["label", "attack_cat", "class", "category", "target"]

# Alias dictionary mapping normalized raw column names -> canonical column names
COLUMN_ALIASES: Dict[str, str] = {
    # Metadata
    "src_ip": "src_ip",
    "source_ip": "src_ip",
    "sip": "src_ip",
    "dst_ip": "dst_ip",
    "destination_ip": "dst_ip",
    "dip": "dst_ip",
    "src_port": "src_port",
    "source_port": "src_port",
    "sport": "src_port",
    "dst_port": "dst_port",
    "destination_port": "dst_port",
    "dport": "dst_port",
    "protocol": "protocol",
    "proto": "protocol",
    # CICFlowMeter numeric features
    "flow_duration": "flow_duration",
    "duration": "flow_duration",
    "total_fwd_packets": "total_fwd_packets",
    "tot_fwd_pkts": "total_fwd_packets",
    "total_fwd_pkts": "total_fwd_packets",
    "total_backward_packets": "total_bwd_packets",
    "total_bwd_packets": "total_bwd_packets",
    "tot_bwd_pkts": "total_bwd_packets",
    "total_length_of_fwd_packets": "total_length_fwd_packets",
    "total_length_fwd_packets": "total_length_fwd_packets",
    "totlen_fwd_pkts": "total_length_fwd_packets",
    "fwd_packets_length_total": "total_length_fwd_packets",
    "total_length_of_bwd_packets": "total_length_bwd_packets",
    "total_length_bwd_packets": "total_length_bwd_packets",
    "totlen_bwd_pkts": "total_length_bwd_packets",
    "bwd_packets_length_total": "total_length_bwd_packets",
    "fwd_packet_length_mean": "fwd_packet_length_mean",
    "fwd_pkt_len_mean": "fwd_packet_length_mean",
    "bwd_packet_length_mean": "bwd_packet_length_mean",
    "bwd_pkt_len_mean": "bwd_packet_length_mean",
    "flow_bytes_s": "flow_bytes_per_s",
    "flow_bytes_per_s": "flow_bytes_per_s",
    "flow_byts_s": "flow_bytes_per_s",
    "flow_packets_s": "flow_packets_per_s",
    "flow_packets_per_s": "flow_packets_per_s",
    "flow_pkts_s": "flow_packets_per_s",
    "flow_iat_mean": "flow_iat_mean",
    "flow_iat_std": "flow_iat_std",
    "fwd_iat_mean": "fwd_iat_mean",
    "syn_flag_count": "syn_flag_count",
    "syn_flag_cnt": "syn_flag_count",
    "rst_flag_count": "rst_flag_count",
    "rst_flag_cnt": "rst_flag_count",
    "psh_flag_count": "psh_flag_count",
    "psh_flag_cnt": "psh_flag_count",
    "ack_flag_count": "ack_flag_count",
    "ack_flag_cnt": "ack_flag_count",
    "packet_length_mean": "packet_length_mean",
    "pkt_len_mean": "packet_length_mean",
    "average_packet_size": "packet_length_mean",
    "packet_length_std": "packet_length_std",
    "pkt_len_std": "packet_length_std",
    "init_win_bytes_forward": "init_win_bytes_forward",
    "init_fwd_win_byts": "init_win_bytes_forward",
    "init_fwd_win_bytes": "init_win_bytes_forward",
    # Label aliases
    "label": "label",
    "attack_cat": "label",
    "class": "label",
    "category": "label",
    "target": "label",
}

PROTOCOL_CODE_MAP: Dict[str, str] = {
    "6": "TCP",
    "6.0": "TCP",
    "17": "UDP",
    "17.0": "UDP",
    "1": "ICMP",
    "1.0": "ICMP",
    "0": "HOPOPT",
}

SUPPORTED_ATTACK_CATEGORIES: List[str] = [
    "Benign",
    "DoS",
    "DDoS",
    "Brute Force",
    "Port Scan",
    "Botnet",
    "Other Suspicious",
]

THREAT_GUIDANCE: Dict[str, Tuple[str, str]] = {
    "DoS": (
        "High-rate single-source Denial-of-Service traffic pattern exhausting target resources.",
        "Apply rate limiting at the perimeter firewall, enable SYN cookies, and inspect source IP traffic volume.",
    ),
    "DDoS": (
        "Distributed flood pattern characterized by extreme packet rate and short flow durations.",
        "Activate upstream DDoS mitigation, deploy geo/ASN rate limits, and isolate impacted service endpoints.",
    ),
    "Brute Force": (
        "Repeated authentication-style flow bursts targeting service ports (e.g., SSH/FTP/RDP/Web).",
        "Enable account lockout/MFA, deploy fail2ban-style throttling, and audit authentication logs for compromised accounts.",
    ),
    "Port Scan": (
        "Reconnaissance probing across ports with elevated SYN flags and minimal payload exchange.",
        "Monitor the source host for lateral movement, block unauthorized probing ranges, and verify exposed service ACLs.",
    ),
    "Botnet": (
        "Periodic command-and-control (C2) beaconing behavior with consistent small packets and steady inter-arrival times.",
        "Quarantine the affected internal endpoint, capture DNS/egress logs, and initiate endpoint malware triage.",
    ),
    "Other Suspicious": (
        "Flow deviates significantly from baseline traffic profiles or matches secondary attack heuristics.",
        "Review full packet metadata, correlate with host logs, and escalate for Tier-2 SOC investigation.",
    ),
}


def normalize_column_name(col: str) -> str:
    """Normalize a raw CSV column header into a canonical snake_case key."""
    cleaned = col.strip().lower()
    cleaned = re.sub(r"[/\-\s]+", "_", cleaned)
    cleaned = re.sub(r"[^a-z0-9_]", "", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    return COLUMN_ALIASES.get(cleaned, cleaned)


def normalize_protocol(val: object) -> str:
    """Normalize numeric or string protocol values to TCP/UDP/ICMP/OTHER."""
    if val is None:
        return "TCP"
    s = str(val).strip().upper()
    if s in PROTOCOL_CODE_MAP:
        return PROTOCOL_CODE_MAP[s]
    if s in {"TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS"}:
        return "TCP" if s in {"HTTP", "HTTPS"} else ("UDP" if s == "DNS" else s)
    if s in {"", "NAN", "NONE"}:
        return "TCP"
    return "OTHER"


def normalize_label(raw_label: object) -> str:
    """Map CIC-IDS2017 and common IDS dataset labels to canonical categories."""
    if raw_label is None:
        return "Other Suspicious"
    s = str(raw_label).strip().lower()
    if not s or s in {"benign", "normal", "0", "safe"}:
        return "Benign"
    if "ddos" in s:
        return "DDoS"
    if "dos" in s or "hulk" in s or "slowloris" in s or "slowhttptest" in s or "goldeneye" in s or "heartbleed" in s:
        return "DoS"
    if "patator" in s or "brute" in s or "ssh" in s or "ftp" in s or "login" in s:
        return "Brute Force"
    if "portscan" in s or "port scan" in s or "scan" in s or "probe" in s:
        return "Port Scan"
    if "bot" in s or "c2" in s:
        return "Botnet"
    return "Other Suspicious"


def compute_risk_level(predicted_class: str, confidence: float, is_anomaly: bool) -> str:
    """Determine threat severity/risk level from ML class, confidence, and anomaly status."""
    if predicted_class == "Benign":
        return "Medium" if is_anomaly else "Low"

    if predicted_class == "DDoS":
        return "Critical" if confidence >= 0.72 or is_anomaly else "High"
    if predicted_class in {"DoS", "Botnet"}:
        if confidence >= 0.85 and is_anomaly:
            return "Critical"
        return "High" if confidence >= 0.60 else "Medium"
    if predicted_class == "Brute Force":
        if confidence >= 0.88 and is_anomaly:
            return "Critical"
        return "High" if confidence >= 0.65 else "Medium"
    if predicted_class == "Port Scan":
        return "High" if confidence >= 0.85 and is_anomaly else "Medium"
    # Other Suspicious
    return "High" if is_anomaly and confidence >= 0.75 else "Medium"
