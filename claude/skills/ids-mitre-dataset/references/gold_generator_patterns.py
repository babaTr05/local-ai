#!/usr/bin/env python3
"""
Gold-Standard Reusable Building Blocks for MITRE ATT&CK v20.1 NIDS Dataset Synthesis.

Copy or adapt these verified primitives in your workspace generator script so every
dataset guarantees:
  - Chronological split-first discipline (donor pools from benign train ONLY)
  - Automatic ~11.5% / 9.8% / 8.2% prevalence budget (train >= val >= test)
  - Disjoint internal RFC1918 footholds with exact benign VLAN and 0 self-traffic
  - Exact 802.1Q Ethernet MTU (<=1518 B), MTU-safe fwd_bytes override, SPAN bwd_pkts
  - RFC 9293 TCP flag overlap, unclamped donor IAT ratios, ICMP src_port=0
  - True interleaved noisy-vs-stealth separation across EVERY technique
  - Vectorized hard-invariant verification on synthetic rows + 100% benign preservation
"""
from __future__ import annotations

import ipaddress
import numpy as np
import pandas as pd


def is_rfc1918(ip: str) -> bool:
    try:
        return ipaddress.ip_address(str(ip).strip()).is_private
    except ValueError:
        return False


def profile_benign_train(df: pd.DataFrame) -> dict:
    """Split chronologically 70/15/15 and profile benign TRAIN topology & physics."""
    df_s = df.sort_values("flow_start_ts").reset_index(drop=True)
    n = len(df_s)
    i_tr, i_va = int(0.70 * n), int(0.85 * n)
    tr = df_s.iloc[:i_tr]

    svc = (
        tr.groupby(["protocol", "dst_ip", "dst_port"])
        .agg(
            n_train=("total_pkts", "size"),
            med_pkts=("total_pkts", "median"),
            med_dur=("duration_sec", "median"),
            med_fb=("fwd_bytes", "median"),
            bwd_zero_frac=("bwd_pkts", lambda s: float((s == 0).mean())),
        )
        .reset_index()
        .query("n_train >= 2")
        .sort_values("n_train", ascending=False)
    )
    svc["is_external"] = ~svc["dst_ip"].map(is_rfc1918)

    # Internal RFC1918 src_ip hosts with a single consistent VLAN
    ip_vlans = df_s.groupby("src_ip")["vlan_id"].nunique()
    clean_ips = set(ip_vlans[ip_vlans == 1].index)
    internal_srcs = (
        tr[tr["src_ip"].isin(clean_ips) & tr["src_ip"].map(is_rfc1918)]
        .groupby(["vlan_id", "src_ip"])
        .size()
        .reset_index(name="n")
        .sort_values(["vlan_id", "n"], ascending=[True, False])
    )
    return {
        "n_total": n,
        "split_indices": (i_tr, i_va),
        "protocols_train": tr["protocol"].value_counts().to_dict(),
        "bwd_zero_frac_train": round(float((tr["bwd_pkts"] == 0).mean()), 4),
        "services_train": svc,
        "internal_srcs_train": internal_srcs,
    }


def allocate_disjoint_footholds(
    internal_srcs: pd.DataFrame, per_split: int = 5
) -> dict[str, list[str]]:
    """Round-robin internal RFC1918 hosts across VLANs into 3 completely disjoint sets."""
    # Interleave across VLANs so every split spans multiple subnets
    by_vlan = [grp["src_ip"].tolist() for _, grp in internal_srcs.groupby("vlan_id")]
    ordered: list[str] = []
    idx = 0
    while len(ordered) < per_split * 3:
        added = False
        for lst in by_vlan:
            if idx < len(lst):
                ordered.append(lst[idx])
                added = True
        if not added:
            break
        idx += 1
    k = min(per_split, len(ordered) // 3)
    assert k >= 3, f"Need >=9 clean internal RFC1918 footholds, found {len(ordered)}"
    return {
        "train": ordered[0::3][:k],
        "val": ordered[1::3][:k],
        "test": ordered[2::3][:k],
    }


def compute_split_counts(
    n_tr: int,
    n_va: int,
    n_te: int,
    node_ids: list[str],
    beacon_nodes: set[str] | None = None,
) -> dict[str, dict[str, int]]:
    """
    Allocate deterministic even per-node counts targeting:
      train ~ 11.5% attack rate, val ~ 9.8%, test ~ 8.2% (train >= val >= test),
      and >= 10 test rows per leaf on baselines >= 5,000 rows (>= 6 on >= 2,000).
    """
    beacon_nodes = beacon_nodes or set()
    m = len(node_ids)
    n_tot = n_tr + n_va + n_te
    min_te = 10 if n_tot >= 5000 else (6 if n_tot >= 2000 else 4)
    min_va = max(min_te + 2, 6 if n_tot >= 2000 else 4)
    min_tr = max(min_va * 4, 24)

    tot_tr = max(m * min_tr, int(round(n_tr * 0.130)))
    tot_va = max(m * min_va, int(round(n_va * 0.108)))
    tot_te = max(m * min_te, int(round(n_te * 0.090)))

    weights = np.array([1.18 if nid in beacon_nodes else 1.0 for nid in node_ids], dtype=float)
    weights /= weights.sum()

    def _even(val: float, lo: int) -> int:
        v = max(lo, int(round(val)))
        return v if v % 2 == 0 else v + 1

    out: dict[str, dict[str, int]] = {}
    for nid, w in zip(node_ids, weights):
        out[nid] = {
            "train": _even(tot_tr * w, min_tr),
            "val": _even(tot_va * w, min_va),
            "test": _even(tot_te * w, min_te),
        }
    return out


def periodic_beacon_ts(
    s0: float, s1: float, k: int, total_k: int, rng: np.random.Generator
) -> float:
    """Periodic +-15% jitter beacon timestamp inside [s0, s1] -> CV ~ 0.08-0.16."""
    interval = (s1 - s0) / (total_k + 1)
    ts = s0 + (k + 1) * interval + rng.uniform(-0.15, 0.15) * interval
    return float(np.clip(ts, s0 + 0.001, s1 - 0.001))


def synthesize_technique_params(
    tid: str,
    proto: str,
    tier: str,
    donor: pd.Series,
    c2_med_fb: float,
    rng: np.random.Generator,
) -> tuple[int, float, float | None, int | None, int | None]:
    """
    Return (pkts, dur, pkt_len_mean_override, force_rst, fwd_bytes_override).
    Enforces true noisy-vs-stealth separation across EVERY technique so
    stealth_vs_benign_auc lands in ~0.80-0.94 while noisy_vs_benign_auc > stealth.
    """
    pl_ovr = None
    rst_ovr = None
    fb_ovr = None

    # 1) Universal donor-anchored stealth for all standard techniques
    if tier == "stealth" and tid not in ("T1046", "T1041", "T1498.001"):
        pkts = max(1, int(round(float(donor["total_pkts"]) * rng.uniform(0.85, 1.20))))
        dur = float(donor["duration_sec"]) * rng.uniform(0.85, 1.20)
        if tid == "T1021.002":
            pkts = max(12, pkts)
        return pkts, dur, pl_ovr, rst_ovr, fb_ovr

    # 2) Technique-specific noisy (and special-semantics stealth) envelopes
    if tid == "T1018":  # ICMP Remote System Discovery (noisy)
        pkts = int(rng.integers(5, 13))
        dur = float(rng.uniform(0.05, 1.2))
    elif tid == "T1046":  # Network Service Discovery (both tiers brief probes!)
        pkts = int(rng.integers(3, 9)) if tier == "noisy" else int(rng.integers(2, 6))
        dur = float(rng.uniform(0.001, 0.25)) if tier == "noisy" else float(min(float(donor["duration_sec"]), 0.35))
        if proto == "TCP" and tier == "noisy" and rng.random() < 0.45:
            rst_ovr = 1
    elif tid == "T1087.002":  # AD LDAP Domain Account Enumeration (noisy)
        pkts = int(rng.integers(22, 56))
        dur = float(max(0.005, float(donor["duration_sec"]) * rng.uniform(1.4, 3.2)))
    elif tid == "T1558.003":  # Kerberoasting (noisy)
        pkts = int(rng.integers(14, 35))
        dur = float(max(0.005, float(donor["duration_sec"]) * rng.uniform(1.3, 3.5)))
    elif tid.startswith("T1110"):  # Password Spraying / Brute Force (noisy)
        pkts = int(rng.integers(14, 36))
        dur = float(max(0.008, float(donor["duration_sec"]) * rng.uniform(0.9, 2.5)))
        if proto == "TCP" and rng.random() < 0.30:
            rst_ovr = 1
    elif tid == "T1021.002":  # SMB Lateral Movement (noisy)
        pkts = int(rng.integers(55, 145))
        dur = float(max(0.015, float(donor["duration_sec"]) * rng.uniform(1.5, 4.0)))
    elif tid in ("T1021.001", "T1021.004", "T1021.006"):  # RDP / SSH / WinRM (noisy)
        pkts = int(rng.integers(35, 110))
        dur = float(max(0.05, float(donor["duration_sec"]) * rng.uniform(1.4, 3.5)))
    elif tid.startswith("T1090"):  # Internal Proxy Tunneling (noisy)
        pkts = int(rng.integers(24, 80))
        dur = float(max(0.05, float(donor["duration_sec"]) * rng.uniform(1.3, 3.0)))
    elif tid == "T1071.001":  # Web Protocols C2 (noisy)
        pkts = int(rng.integers(18, 36))
        dur = float(max(0.15, float(donor["duration_sec"]) * rng.uniform(0.9, 1.8)))
    elif tid == "T1071.004":  # DNS C2 Tunneling (noisy elevated encoded payloads)
        pkts = int(rng.integers(3, 11))
        dur = float(rng.uniform(0.003, 0.35))
        pl_ovr = float(rng.uniform(210.0, 380.0))
    elif tid == "T1041":  # Exfiltration Over SAME C2 (>= 2x C2 median fwd_bytes)
        if tier == "noisy":
            fb_ovr = int(round(c2_med_fb * rng.uniform(4.0, 10.0)))
            pkts = int(rng.integers(85, 220))
            dur = float(rng.uniform(0.8, 6.0))
        else:
            fb_ovr = int(round(c2_med_fb * rng.uniform(2.0, 3.8)))
            pkts = int(rng.integers(32, 70))
            dur = float(max(0.25, float(donor["duration_sec"]) * rng.uniform(1.2, 2.8)))
    elif tid.startswith("T1048"):  # Exfil Over Unencrypted Non-C2 Protocol (noisy)
        pkts = int(rng.integers(70, 200))
        dur = float(rng.uniform(0.3, 6.0))
    elif tid.startswith("T1498"):  # Direct Network Flood (NIC-bounded, TCP + UDP)
        if tier == "noisy":
            pkts = int(rng.integers(300, 1800))
            pps = float(rng.uniform(350.0, 4000.0))
            dur = float(np.clip(pkts / pps, 0.4, 5.0))
        else:
            pkts = int(rng.integers(60, 180))
            dur = float(rng.uniform(1.0, 6.0))
    else:
        pkts = max(1, int(round(float(donor["total_pkts"]) * rng.uniform(1.3, 2.2))))
        dur = float(donor["duration_sec"]) * rng.uniform(1.1, 2.0)

    return pkts, dur, pl_ovr, rst_ovr, fb_ovr


def build_wire_faithful_flow(
    donor: pd.Series,
    vlan_map: dict[str, int],
    proto: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    ts: float,
    pkts: int,
    dur: float,
    tier: str,
    node: dict,
    campaign_id: str,
    split: str,
    rng: np.random.Generator,
    pkt_len_mean_override: float | None = None,
    force_rst: int | None = None,
    fwd_bytes_override: int | None = None,
) -> dict:
    """Synthesize one wire-faithful NIDS flow obeying every L2/L3/L4 physics law."""
    tp = int(max(1, pkts))
    dur = float(max(0.0, dur))
    if tp >= 5:
        dur = max(dur, tp / 120000.0)  # NIC wire-speed ceiling protection

    # 1) Strict SPAN mirror bwd_pkts fidelity
    d_tp = max(int(donor["total_pkts"]), 1)
    scale = tp / d_tp
    if int(donor["bwd_pkts"]) == 0:
        bwd_pkts, bwd_bytes = 0, 0
    else:
        bwd_pkts = int(np.clip(round(float(donor["bwd_pkts"]) * scale), 0, tp - 1))
        d_bwd_mean = float(donor["bwd_bytes"]) / max(int(donor["bwd_pkts"]), 1)
        bwd_bytes = int(round(bwd_pkts * d_bwd_mean)) if bwd_pkts > 0 else 0
    fwd_pkts = tp - bwd_pkts

    # 2) Exact 802.1Q Ethernet frame lengths (never jitter pkt_len_min/max!)
    pl_min = int(donor["pkt_len_min"])
    pl_max = int(donor["pkt_len_max"])
    pl_std = float(donor["pkt_len_std"])
    if pkt_len_mean_override is not None:
        pl_mean = float(np.clip(pkt_len_mean_override, pl_min, 1518.0))
        if pl_mean > pl_max:
            pl_max = int(min(1518, round(pl_mean * rng.uniform(1.05, 1.25))))
            pl_std = max(pl_std, round((pl_max - pl_min) * 0.22, 3))
    else:
        pl_mean = float(np.clip(float(donor["pkt_len_mean"]) * rng.uniform(0.94, 1.06), pl_min, pl_max))

    # 3) MTU-safe byte volume (if override exceeds MTU, bump tp to stay <= 1518 B!)
    if fwd_bytes_override is not None:
        fwd_bytes = int(max(fwd_pkts * pl_min, fwd_bytes_override))
        eff_mean = (fwd_bytes + bwd_bytes) / tp
        if eff_mean > 1518.0:
            tp = int(np.ceil((fwd_bytes + bwd_bytes) / min(1450.0, float(max(pl_max, 512)))))
            fwd_pkts = tp - bwd_pkts
            eff_mean = (fwd_bytes + bwd_bytes) / tp
        pl_mean = float(np.clip(eff_mean, pl_min, min(1518.0, max(pl_max, eff_mean))))
        if pl_mean > pl_max:
            pl_max = int(min(1518, np.ceil(pl_mean)))
    else:
        fwd_bytes = int(max(fwd_pkts * pl_min, round(fwd_pkts * pl_mean)))
        if tp == 1 and bwd_pkts == 0:
            pl_min = pl_max = fwd_bytes
            pl_mean = float(fwd_bytes)
            pl_std = 0.0

    total_bytes = fwd_bytes + bwd_bytes
    eff_dur = max(dur, 1e-6)
    if tp >= 5 and (total_bytes / eff_dur) > 1.0e9:
        dur = max(dur, total_bytes / 5.0e8)
        eff_dur = dur

    # 4) Exact IAT-duration physics with unclamped donor micro-burst ratios
    if tp <= 1:
        iat_min = iat_mean = iat_max = iat_std = 0.0
    else:
        dur_ms = dur * 1000.0
        iat_mean = dur_ms / (tp - 1)
        d_mean = float(donor["iat_mean_ms"])
        if d_mean > 0:
            r_min = float(donor["iat_min_ms"]) / d_mean
            r_max = float(donor["iat_max_ms"]) / d_mean
            r_std = float(donor["iat_std_ms"]) / d_mean
        else:
            r_min, r_max, r_std = 0.0005, 1.2, 0.15
        iat_min = float(min(max(0.0, iat_mean * r_min * rng.uniform(0.85, 1.15)), iat_mean))
        iat_max = float(max(iat_mean, min(iat_mean * r_max * rng.uniform(0.85, 1.15), dur_ms)))
        iat_std = float(max(0.0, iat_mean * r_std * rng.uniform(0.85, 1.15)))

    # 5) RFC 9293 TCP flag overlap scaled directly from donor
    if proto == "TCP":
        syn = int(min(tp, max(1 if int(donor["tcp_syn_cnt"]) > 0 else 0, int(donor["tcp_syn_cnt"]))))
        fin = int(min(tp, int(donor["tcp_fin_cnt"])))
        ack = int(min(tp, round(tp * float(donor["tcp_ack_cnt"]) / d_tp)))
        psh = int(min(tp, round(tp * float(donor["tcp_psh_cnt"]) / d_tp * rng.uniform(0.9, 1.1))))
        rst = int(min(tp, force_rst)) if force_rst is not None else int(min(tp, int(donor["tcp_rst_cnt"])))
        urg = 0
    else:
        syn = ack = fin = rst = psh = urg = 0

    src_port = 0 if proto == "ICMP" else int(rng.integers(32768, 60999))
    return {
        "flow_start_ts": float(ts),
        "flow_end_ts": float(ts + dur),
        "duration_sec": float(dur),
        "vlan_id": int(vlan_map[src_ip]),
        "protocol": proto,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": int(dst_port),
        "fwd_pkts": int(fwd_pkts),
        "bwd_pkts": int(bwd_pkts),
        "total_pkts": int(tp),
        "fwd_bytes": int(fwd_bytes),
        "bwd_bytes": int(bwd_bytes),
        "total_bytes": int(total_bytes),
        "bytes_per_sec": round(total_bytes / eff_dur, 3),
        "pkts_per_sec": round(tp / eff_dur, 3),
        "pkt_len_min": int(pl_min),
        "pkt_len_mean": round(pl_mean, 3),
        "pkt_len_max": int(pl_max),
        "pkt_len_std": round(pl_std, 3),
        "iat_min_ms": round(iat_min, 6),
        "iat_mean_ms": round(iat_mean, 6),
        "iat_max_ms": round(iat_max, 6),
        "iat_std_ms": round(iat_std, 6),
        "tcp_syn_cnt": syn,
        "tcp_ack_cnt": ack,
        "tcp_fin_cnt": fin,
        "tcp_rst_cnt": rst,
        "tcp_psh_cnt": psh,
        "tcp_urg_cnt": urg,
        "label": "attack",
        "mitre_tactic_id": node["mitre_tactic_id"],
        "mitre_tactic_name": node["mitre_tactic_name"],
        "mitre_technique_id": node["mitre_technique_id"],
        "mitre_technique_name": node["mitre_technique_name"],
        "campaign_id": campaign_id,
        "attack_tree_node_id": node["node_id"],
        "attack_tree_branch": node["branch"],
        "difficulty_tier": tier,
        "is_synthetic": True,
        "split": split,
    }


def verify_attack_invariants(att: pd.DataFrame, ben_orig: pd.DataFrame, full: pd.DataFrame) -> None:
    """Fast vectorized invariant check on synthetic attack rows + 100% benign preservation."""
    assert (att["src_ip"] != att["dst_ip"]).all(), "Self-traffic detected!"
    assert (att["total_pkts"] == att["fwd_pkts"] + att["bwd_pkts"]).all()
    assert (att["total_bytes"] == att["fwd_bytes"] + att["bwd_bytes"]).all()
    assert ((att["bwd_pkts"] == 0) == (att["bwd_bytes"] == 0)).all()
    assert (att["pkt_len_min"] <= att["pkt_len_mean"] + 1e-6).all()
    assert (att["pkt_len_mean"] <= att["pkt_len_max"] + 1e-6).all()
    assert (att["pkt_len_max"] <= 1518).all()
    icmp = att[att["protocol"] == "ICMP"]
    if len(icmp) > 0:
        assert (icmp["src_port"] == 0).all() and (icmp["dst_port"] == 0).all()
    mp2 = att[att["total_pkts"] >= 2]
    assert (mp2["iat_min_ms"] <= mp2["iat_mean_ms"] + 1e-5).all()
    assert (mp2["iat_mean_ms"] <= mp2["iat_max_ms"] + 1e-5).all()
    assert (mp2["iat_max_ms"] <= mp2["duration_sec"] * 1000.0 + 1e-3).all()
    mp5 = att[att["total_pkts"] >= 5]
    assert (mp5["pkts_per_sec"] <= 200_000).all()
    assert (mp5["bytes_per_sec"] <= 1.25e9).all()
    assert full.isna().sum().sum() == 0, "Null cells found!"
    b_check = full.loc[full["label"] == "benign", ben_orig.columns].reset_index(drop=True)
    assert all(b_check[c].equals(ben_orig[c]) for c in ben_orig.columns), "Benign rows were modified!"
