#!/usr/bin/env python3
"""
Export a clean ChatML / <think> Reasoning Distillation & SFT Corpus (.jsonl)
for MITRE ATT&CK v20.1 NIDS Dataset Engineering.

Compatible with Unsloth, Hugging Face TRL (SFTTrainer), Axolotl, and LLaMA-Factory.
Strictly defensive offline IDS data engineering; contains zero PII, secrets, or raw PCAPs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


SYSTEM_PROMPT = (
    "You are an expert defensive ML & NIDS threat-modeling and data engineering agent. "
    "You inspect benign network flow baselines chronologically (train/val/test 70/15/15 split-first), "
    "map train-observed TCP/UDP/ICMP enterprise services to verified MITRE ATT&CK v20.1 techniques, "
    "design causal hierarchical Attack Trees (AND/OR DAGs with non_root_parent_ratio == 1.0), "
    "synthesize wire-faithful noisy and stealth attack flows obeying 802.1Q MTU, SPAN directionality, "
    "RFC 9293 TCP flags, unclamped donor IAT ratios, periodic +-15% C2 beacons, and physical NIC caps, "
    "and verify 0-violation double-PASS quality via dataset_validate_labels and dataset_audit_leakage."
)


def _example(user_msg: str, think: str, assistant_answer: str, category: str, tags: list[str]) -> dict:
    return {
        "category": category,
        "tags": tags,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
            {"role": "assistant", "content": f"<think>\n{think.strip()}\n</think>\n\n{assistant_answer.strip()}"},
        ],
    }


def _read_optional(path: Path | None) -> str:
    if path and path.is_file():
        return path.read_text(encoding="utf-8", errors="replace").strip()
    return ""


def build_corpus(
    repo_root: Path,
    f02_tree: Path | None = None,
    f02_gen: Path | None = None,
    f05_tree: Path | None = None,
    f05_gen: Path | None = None,
    f01_tree: Path | None = None,
    f01_gen: Path | None = None,
) -> list[dict]:
    playbook = _read_optional(repo_root / "claude" / "skills" / "ids-mitre-dataset" / "references" / "expert_reasoning_playbook.md")
    gold_patterns = _read_optional(repo_root / "claude" / "skills" / "ids-mitre-dataset" / "references" / "gold_generator_patterns.py")

    examples: list[dict] = []

    # ------------------------------------------------------------------
    # 1. Gold End-to-End Topology Examples (Attack Tree + Generator)
    # ------------------------------------------------------------------
    t_f02 = _read_optional(f02_tree)
    g_f02 = _read_optional(f02_gen)
    if t_f02 and g_f02:
        examples.append(_example(
            user_msg=(
                "We profiled a corporate HQ benign baseline (`data/benign_flows.parquet`, 9,454 flows across 6 VLANs "
                "on `172.16.0.0/16`, sorted chronologically 70/15/15 -> train=6,617, val=1,418, test=1,419). "
                "Benign train contains: ICMP echo to internal servers (`172.16.2.10`, `172.16.8.11`, `172.16.6.10`, `172.16.4.11`), "
                "AD DC `172.16.2.10` (`:88` Kerberos, `:389` LDAP, `:445` SMB, UDP `:53` DNS), File/DB VLAN (`172.16.6.10:445`, "
                "`172.16.6.11:3306` MySQL), App/Mail/VoIP (`172.16.4.10:443` ERP, `172.16.4.12:993` IMAPS & `:587` SMTP, "
                "`172.16.4.13:5060` UDP SIP), Monitoring (`172.16.8.11:80`), external HTTPS (`198.19.11.41:443`), and external DNS (`198.18.203.53:53`). "
                "SPAN mirror is predominantly unidirectional (`bwd_pkts == 0` >95%). No HTTP proxy port exists. "
                "Design the complete hierarchical MITRE ATT&CK v20.1 Attack Tree JSON and deterministic Python generator (SEED=20261225) "
                "covering TCP, UDP, and ICMP with ~11% attack prevalence and true noisy-vs-stealth separation."
            ),
            think=(
                "1. Split-first & topology audit:\n"
                "   - n=9,454 -> train=6,617, val=1,418, test=1,419. All calibration and donor pools MUST use train_df only.\n"
                "   - Protocols present in benign train: TCP, UDP, AND ICMP -> we MUST include ICMP (`T1018` Remote System Discovery) with `src_port=0, dst_port=0`.\n"
                "   - No proxy port (`:3128/:8080/:8888/:1080`) exists -> cleanly skip `T1090.001`.\n"
                "   - AD services (`:389` LDAP, `:88` Kerberos) exist -> include `T1087.002` (Domain Account) and `T1558.003` (Kerberoasting) alongside `T1110.003` (Password Spraying) across SMB/ERP/IMAPS.\n"
                "   - Diverse internal ports (AD, SMB, MySQL `:3306`, ERP `:443`, SIP VoIP UDP `:5060`) -> rich multi-protocol `T1046` probes (`<=10 pkts`, `<0.35s`).\n"
                "   - Lateral movement on `TCP :445` -> `T1021.002`.\n"
                "   - External web (`198.19.11.41:443`) + external DNS (`198.18.203.53:53`) -> dual periodic +-15% jitter C2 (`T1071.001`, `T1071.004`, CV~0.10).\n"
                "   - Dual exfiltration: `T1041` over EXACT SAME persistent C2 (`198.19.11.41:443`, `>=2x` C2 median `fwd_bytes`, MTU-safe packet count adjustment) + `T1048.003` over distinct unencrypted HTTP `:80` and SMTP `:587`.\n"
                "   - Impact (`T1498.001`): target internal corporate ERP `:443` + internal DNS `UDP :53` (NEVER flood our own external C2!), bounded by physical NIC caps (`<=200k pps`, `<=1.25e9 B/s`).\n"
                "2. Causal Attack Tree DAG (non_root_parent_ratio == 1.0):\n"
                "   - ROOT -> N1_HOST_DISC (Stage 1, T1018) -> N2_SVC_SCAN (Stage 1, T1046) -> N3_AD_ENUM (Stage 2, T1087.002) -> N4_KERBEROAST (Stage 3, T1558.003) & N5_PW_SPRAY (Stage 3, T1110.003) -> N6_SMB_LAT (Stage 4, T1021.002) -> N7_WEB_C2 (Stage 5, T1071.001) & N8_DNS_C2 (Stage 5, T1071.004) -> N9_EXFIL_C2 (Stage 6, T1041, parent=N7_WEB_C2), N10_EXFIL_ALT (Stage 6, T1048.003, parent=N6_SMB_LAT), N11_IMPACT (Stage 6, T1498.001, parent=N6_SMB_LAT).\n"
                "3. Prevalence budget (~11.5% train / ~10% val / ~8.5% test):\n"
                "   - 11 leaf nodes: allocate 68-96 train, 10-18 val, 10-14 test rows per node -> total ~880 train (11.7%), ~165 val (10.4%), ~132 test (8.5%), strictly train >= val >= test and >=10 test rows/class.\n"
                "4. True Noisy-vs-Stealth Separation Law:\n"
                "   - Interleave `tier = 'noisy' if (k % 2 == 0) else 'stealth'` across time.\n"
                "   - EVERY technique branches on `tier`: standard techniques anchor stealth `pkts` and `dur` to `donor * U(0.85, 1.20)` with exact donor wire lengths (`pkt_len_min/max/std`), strict SPAN `bwd_pkts == 0` preservation, RFC 9293 donor TCP flag scaling, and unclamped donor IAT ratios. Special tiers (`T1046`, `T1041`, `T1498.001`) have distinct realistic stealth envelopes.\n"
                "   - Result: stealth RF lands ~0.90-0.94 while noisy RF is ~0.985, zero leakage, zero domain violations."
            ),
            assistant_answer=(
                "### 1. Hierarchical Attack Tree (`output/attack_tree.json`)\n```json\n"
                f"{t_f02}\n```\n\n"
                "### 2. Deterministic Gold Generator (`scripts/generate_family02_mitre.py`)\n```python\n"
                f"{g_f02}\n```"
            ),
            category="end_to_end_topology_synthesis",
            tags=["family-02", "TCP", "UDP", "ICMP", "ActiveDirectory", "T1018", "T1087.002", "T1558.003", "stealth_grading"],
        ))

    t_f05 = _read_optional(f05_tree)
    g_f05 = _read_optional(f05_gen)
    if t_f05 and g_f05:
        examples.append(_example(
            user_msg=(
                "We profiled a corporate branch baseline (`data/benign_flows.parquet`, 3,806 flows on `192.168.64-68.x`, "
                "VLANs 30-34 & 99). Benign train contains an internal Squid HTTP proxy (`192.168.68.11:3128`), SMB (`192.168.67.10:445`), "
                "internal HTTPS (`192.168.66.10:443`), internal DNS (`192.168.65.10:53`), IPP printing (`192.168.68.47:631`), "
                "external HTTPS (`198.19.75.41:443`), and external DNS (`198.18.62.53:53`). "
                "Design the hierarchical MITRE ATT&CK v20.1 Attack Tree JSON (making sure `T1090.001` uses the real proxy port `:3128`!) "
                "and deterministic Python generator."
            ),
            think=(
                "1. Proxy port gate: Benign train explicitly has `192.168.68.11:3128` (Squid proxy). Therefore `T1090.001` (Internal Proxy) MUST target `('TCP', '192.168.68.11', 3128)` — targeting `:443` would fail domain audit.\n"
                "2. External C2 endpoints exist (`198.19.75.41:443` and `198.18.62.53:53`): bind `T1071.001` and `T1041` to `198.19.75.41:443`, and `T1071.004` to `198.18.62.53:53` on a unified periodic +-15% jitter beacon grid.\n"
                "3. Alternative unencrypted exfiltration (`T1048.003`): bind to distinct train-observed service `192.168.68.47:631` (never sharing `T1041`'s endpoint).\n"
                "4. Disjoint internal RFC1918 footholds: 6 internal hosts per split across `192.168.64-68.x` with 0 overlap and exact benign VLAN mapping.\n"
                "5. Prevalence budget on 3,806 benign rows (train=2,664, val=571, test=571): 300 train (10.1%), 60 val (9.5%), 59 test (9.4%), strictly `train >= val >= test`."
            ),
            assistant_answer=(
                "### 1. Hierarchical Attack Tree (`output/attack_tree.json`)\n```json\n"
                f"{t_f05}\n```\n\n"
                "### 2. Deterministic Generator (`scripts/generate_family05_mitre.py`)\n```python\n"
                f"{g_f05}\n```"
            ),
            category="end_to_end_topology_synthesis",
            tags=["family-05", "SquidProxy", "T1090.001", "TCP", "UDP", "periodic_beacons"],
        ))

    t_f01 = _read_optional(f01_tree)
    g_f01 = _read_optional(f01_gen)
    if t_f01 and g_f01:
        examples.append(_example(
            user_msg=(
                "We profiled a mid-size office baseline (`data/benign_flows.parquet`, 5,330 flows on `192.168.0-4.x`, VLANs 100-104 & 199). "
                "Benign train has Kerberos `192.168.1.10:88`, LDAP `192.168.1.10:389`, internal DNS `192.168.1.10:53`, SMB `192.168.3.10:445`, "
                "FTP `192.168.3.10:21`, PostgreSQL `192.168.3.11:5432`, internal HTTPS `192.168.2.10:443`, and external HTTPS `198.18.248.41:443`. "
                "There is NO internal HTTP proxy port in benign train. Design an 8-technique hierarchical Attack Tree and generator."
            ),
            think=(
                "1. Absent service discipline: No proxy port (`3128/8080/8888/1080`) exists in benign train -> omit `T1090.001` cleanly rather than fabricating an unseen port or faking it on `:443`.\n"
                "2. Select 8 grounded techniques: `T1046` (multi-service probes across :88, :389, :445, :443, :5432), `T1110.003` (:389/:88), `T1021.002` (:445), `T1071.001` (external `198.18.248.41:443`), `T1071.004` (UDP :53), `T1041` (same external `:443`, >=2x C2 median), `T1048.003` (unencrypted FTP `:21`), `T1498.001` (internal HTTPS `:443`).\n"
                "3. Ensure `train >= val >= test` prevalence (~10.0% / 9.0% / 7.0%), disjoint RFC1918 footholds, and 0-violation double-PASS."
            ),
            assistant_answer=(
                "### 1. Hierarchical Attack Tree (`output/attack_tree.json`)\n```json\n"
                f"{t_f01}\n```\n\n"
                "### 2. Deterministic Generator (`scripts/generate_family01_mitre.py`)\n```python\n"
                f"{g_f01}\n```"
            ),
            category="end_to_end_topology_synthesis",
            tags=["family-01", "FTP_exfil", "absent_proxy_skip", "PostgreSQL", "TCP", "UDP"],
        ))

    # ------------------------------------------------------------------
    # 2. Core Methodological & Reasoning Distillation Examples
    # ------------------------------------------------------------------
    examples.append(_example(
        user_msg=(
            "Audit returned REVIEW_REQUIRED with:\n"
            "- `behavioral_rf_stealth = 0.9897` (>= 0.985)\n"
            "- `noisy_vs_benign_auc = 0.9872`, `stealth_vs_benign_auc = 0.9897` (stealth is easier to detect than noisy!)\n"
            "- `Low attack prevalence in train split (0.0378 < 0.06 on 9454 benign rows)`\n"
            "Diagnose the root causes and show the exact code fix."
        ),
        think=(
            "Two independent defects caused these flags:\n"
            "1. Why is `stealth_vs_benign_auc` (0.9897) HIGHER than `noisy_vs_benign_auc` (0.9872)?\n"
            "   - Inspecting the generator loop reveals two classic bugs:\n"
            "     (a) `tier = 'noisy' if k < noisy_n else 'stealth'` groups tiers temporally instead of interleaving `k % 2 == 0`.\n"
            "     (b) Most techniques (T1110.003, T1021.002, T1071.001, T1041, T1048.003, T1498.001) did NOT branch on `if tier == 'stealth':` at all — they used the same noisy packet/duration amplification for stealth rows!\n"
            "   - Fix: Interleave `tier = 'noisy' if (k % 2 == 0) else 'stealth'` AND enforce universal donor-anchored stealth (`pkts = max(1, round(donor.total_pkts * U(0.85, 1.20)))`, `dur = donor.duration_sec * U(0.85, 1.20)`) on all standard techniques, plus calibrated stealth envelopes for `T1046` (2-5 pkts, rst=0), `T1041` (2.0-3.8x C2 median, 32-70 pkts), and `T1498.001` (pulse 60-180 pkts over 1-6s).\n"
            "2. Why is `train_attack_rate = 0.0378` on 9,454 benign rows?\n"
            "   - The generator hardcoded tiny counts like `(20, 4, 3)` instead of scaling from benign split sizes (`n_tr=6,617, n_va=1,418, n_te=1,419`).\n"
            "   - Fix: Compute `tot_tr = round(n_tr * 0.130)` (~11.5% train), `tot_va = round(n_va * 0.108)` (~9.8% val), `tot_te = round(n_te * 0.090)` (~8.2% test), with even counts and `>= 10` test rows per node."
        ),
        assistant_answer=(
            "### Root-Cause Diagnosis\n"
            "1. **Stealth/Noisy Tier Inversion (`0.9897 > 0.9872`):** Your techniques did not branch on `tier == 'stealth'` (they applied noisy packet/volume multipliers to stealth rows) and grouped tiers sequentially (`k < noisy_n`) instead of interleaving.\n"
            "2. **Timid Prevalence (`3.78%`):** Fixed small counts `(20, 4, 3)` ignore the 9,454-row baseline scale and starve multi-class test evaluation.\n\n"
            "### Exact Fix\n"
            "```python\n"
            "# 1. Scale deterministic split budgets to ~11.5% / 9.8% / 8.2% (train >= val >= test)\n"
            "tot_tr = max(M * 24, int(round(n_tr * 0.130)))\n"
            "tot_va = max(M * 6,  int(round(n_va * 0.108)))\n"
            "tot_te = max(M * 10, int(round(n_te * 0.090)))\n\n"
            "# 2. Interleave noisy/stealth and anchor EVERY technique's stealth tier to matched benign train donor\n"
            "tier = 'noisy' if (k % 2 == 0) else 'stealth'\n"
            "if tier == 'stealth' and tid not in ('T1046', 'T1041', 'T1498.001'):\n"
            "    pkts = max(1, int(round(float(donor['total_pkts']) * rng.uniform(0.85, 1.20))))\n"
            "    dur = float(donor['duration_sec']) * rng.uniform(0.85, 1.20)\n"
            "    if tid == 'T1021.002':\n"
            "        pkts = max(12, pkts)\n"
            "```\n"
            "Re-running with this pattern drops `stealth_vs_benign_auc` cleanly into **`0.85–0.94`** while keeping `noisy_vs_benign_auc` at **`0.97–0.99`** (`noisy > stealth`) and brings `train/val/test` prevalence into **`~11.5% / 9.8% / 8.2%`**."
        ),
        category="audit_debugging_reasoning",
        tags=["stealth_grading", "tier_inversion", "prevalence_budget"],
    ))

    examples.append(_example(
        user_msg=(
            "My behavioral RF Test ROC-AUC hit `0.9998` with top features `pkt_len_max`, `pkt_len_min`, and `bwd_pkts`. "
            "Why did this happen on a SPAN mirror dataset, and how do I fix it permanently?"
        ),
        think=(
            "Inspecting the top-3 RF discriminators immediately explains the wire-physics leak:\n"
            "1. `pkt_len_max` / `pkt_len_min`: On real 802.1Q Ethernet, control frames (e.g., 70 B TCP SYN/ACK) and full-MSS segments (1518 B Ethernet MTU) have exact discrete byte lengths. Multiplying `donor.pkt_len_max` by `U(0.9, 1.1)` creates physically impossible >1518 B frames (e.g., 1620 B) or non-standard control sizes (64/76 B), which tree models split at AUC=1.0.\n"
            "2. `bwd_pkts`: On unidirectional SPAN captures, >95% of benign flows have `bwd_pkts == 0` and `bwd_bytes == 0`. Generating synthetic `bwd_pkts > 0` on attack flows when `donor.bwd_pkts == 0` gives RandomForest a trivial split rule (`bwd_pkts > 0 => attack`).\n"
            "3. Also watch out for `fwd_bytes_override` (e.g., `T1041`): if `fwd_bytes / tp > 1518`, bump `tp = ceil(total_bytes / min(1450, pl_max))` so MTU <= 1518 is strictly preserved."
        ),
        assistant_answer=(
            "### Root Cause\n"
            "- **Ethernet MTU & Control-Frame Jitter Leak:** Jittering `pkt_len_min`/`pkt_len_max` breaks exact 802.1Q wire sizes (`70 B`, `1518 B` MTU).\n"
            "- **SPAN Unidirectional Mirror Leak:** Creating `bwd_pkts > 0` when the sampled benign donor has `bwd_pkts == 0` lets a single tree split separate all attacks.\n\n"
            "### Exact Wire-Faithful Fix\n"
            "```python\n"
            "# Strict SPAN mirror bwd_pkts fidelity\n"
            "if int(donor['bwd_pkts']) == 0:\n"
            "    bwd_pkts, bwd_bytes = 0, 0\n"
            "else:\n"
            "    bwd_pkts = int(np.clip(round(float(donor['bwd_pkts']) * (tp / max(int(donor['total_pkts']), 1))), 0, tp - 1))\n"
            "    bwd_bytes = int(round(bwd_pkts * (float(donor['bwd_bytes']) / max(int(donor['bwd_pkts']), 1)))) if bwd_pkts > 0 else 0\n\n"
            "# Exact 802.1Q Ethernet frame bounds (NEVER jitter min/max!)\n"
            "pl_min = int(donor['pkt_len_min'])\n"
            "pl_max = int(donor['pkt_len_max'])\n"
            "pl_std = float(donor['pkt_len_std'])\n"
            "pl_mean = float(np.clip(float(donor['pkt_len_mean']) * rng.uniform(0.94, 1.06), pl_min, pl_max))\n"
            "```"
        ),
        category="audit_debugging_reasoning",
        tags=["ethernet_mtu", "span_mirror", "bwd_pkts", "pkt_len_max"],
    ))

    examples.append(_example(
        user_msg=(
            "My behavioral RF Test ROC-AUC hit `0.9992` with top features `iat_min_ms`, `iat_max_ms`, and `tcp_psh_cnt`. "
            "How do real TCP micro-burst IATs and RFC 9293 TCP flags behave, and how should my generator compute them?"
        ),
        think=(
            "Two subtle synthetic artifacts cause this exact top-feature signature:\n"
            "1. **Floored `r_min` / Capped `r_max` on IATs:** Real NIC/kernel TCP bursts transmit back-to-back segments microseconds apart (`iat_min_ms ~ 0.002 ms` while `iat_mean_ms ~ 40 ms` -> ratio `r_min ~ 5e-5`), and idle gaps create `r_max` up to `total_pkts - 1`. Flooring `r_min` at `0.001` or capping `r_max` at `3.0` pushes every synthetic flow into a disjoint IAT region.\n"
            "2. **RFC 9293 TCP Flag Overlap:** On real TCP, `ACK` co-occurs with `PSH+ACK` and `FIN+ACK` (so `tcp_ack_cnt ~ total_pkts - 1`, NOT `pkts - 1 - fin - psh`), and `PSH` is only set on ~20-45% of segments (NEVER hardcode `tcp_psh_cnt = pkts - 2`!).\n"
            "3. Always scale `r_min`, `r_max`, `r_std` directly from the donor without artificial floors/caps, and scale `tcp_ack_cnt` and `tcp_psh_cnt` proportionally from `donor.tcp_* / donor.total_pkts`."
        ),
        assistant_answer=(
            "### Exact Wire-Faithful IAT & RFC 9293 TCP Flag Formulas\n"
            "```python\n"
            "# 1. Exact IAT-duration identity with unclamped donor micro-burst ratios\n"
            "if tp <= 1:\n"
            "    iat_min = iat_mean = iat_max = iat_std = 0.0\n"
            "else:\n"
            "    dur_ms = dur * 1000.0\n"
            "    iat_mean = dur_ms / (tp - 1)\n"
            "    d_mean = float(donor['iat_mean_ms'])\n"
            "    if d_mean > 0:\n"
            "        r_min = float(donor['iat_min_ms']) / d_mean\n"
            "        r_max = float(donor['iat_max_ms']) / d_mean\n"
            "        r_std = float(donor['iat_std_ms']) / d_mean\n"
            "    else:\n"
            "        r_min, r_max, r_std = 0.0005, 1.2, 0.15\n"
            "    iat_min = float(min(max(0.0, iat_mean * r_min * rng.uniform(0.85, 1.15)), iat_mean))\n"
            "    iat_max = float(max(iat_mean, min(iat_mean * r_max * rng.uniform(0.85, 1.15), dur_ms)))\n"
            "    iat_std = float(max(0.0, iat_mean * r_std * rng.uniform(0.85, 1.15)))\n\n"
            "# 2. RFC 9293 TCP flag overlap scaled directly from donor\n"
            "if proto == 'TCP':\n"
            "    syn = int(min(tp, max(1 if int(donor['tcp_syn_cnt']) > 0 else 0, int(donor['tcp_syn_cnt']))))\n"
            "    fin = int(min(tp, int(donor['tcp_fin_cnt'])))\n"
            "    ack = int(min(tp, round(tp * float(donor['tcp_ack_cnt']) / d_tp)))\n"
            "    psh = int(min(tp, round(tp * float(donor['tcp_psh_cnt']) / d_tp * rng.uniform(0.9, 1.1))))\n"
            "    rst = int(min(tp, force_rst)) if force_rst is not None else int(min(tp, int(donor['tcp_rst_cnt'])))\n"
            "    urg = 0\n"
            "else:\n"
            "    syn = ack = fin = rst = psh = urg = 0\n"
            "```"
        ),
        category="audit_debugging_reasoning",
        tags=["iat_microburst", "rfc9293", "tcp_psh_cnt", "tcp_ack_cnt"],
    ))

    examples.append(_example(
        user_msg=(
            "Audit flagged three domain violations:\n"
            "1) `T1071.001 C2 beacon inter-arrival CV=0.612 (>0.35)`\n"
            "2) `T1041 Exfiltration median fwd_bytes (3800B) must be >=1.5x C2 beacon median fwd_bytes (3100B)`\n"
            "3) `Impossible NIC wire-speed on multi-packet attacks: 18 rows >200k pps, 12 rows pack >=100 pkts into <5ms`\n"
            "Explain why each failed and provide the exact fixes."
        ),
        think=(
            "1. C2 beacon CV = 0.612 (~exponential/uniform random arrivals): Using `rng.uniform(s0, s1)` creates uniform random timestamps whose inter-arrival CV is ~0.6-1.0, NOT periodic C2 beaconing! Fix: place ALL `K` beacons in `(split, campaign_id)` on ONE fixed periodic grid with +-15% jitter (`interval = (s1 - s0) / (K + 1)`), yielding `CV ~ 0.08-0.16`.\n"
            "2. T1041 volume too close to C2 beacon: Exfiltration over C2 must move substantively more outbound bytes than routine heartbeat check-ins. Compute `c2_med_fb` from the `T1071.001` donor pool and enforce `4.0-10.0x` on noisy and `2.0-3.8x` on stealth via MTU-safe `fwd_bytes_override`.\n"
            "3. Impossible NIC wire-speed on T1498.001: Multiplying packet count by 500x while keeping a 0.00004s benign donor duration produces millions of pps (>100 Gbps!). Fix: sample flood `pkts` (300-1800) AND realistic `pps` (350-4000 pps), derive `dur = np.clip(pkts / pps, 0.4, 5.0)`, and enforce `dur >= tp / 120_000` and `total_bytes / dur <= 1.0e9` BEFORE computing IATs."
        ),
        assistant_answer=(
            "### Exact Fixes for C2 Beacons, C2 Exfiltration & NIC-Bounded Floods\n"
            "```python\n"
            "# 1. Unified periodic +-15% jitter beacon grid per (split, campaign_id) -> CV ~ 0.10\n"
            "interval = (s1 - s0) / (K + 1)\n"
            "ts = float(np.clip(s0 + (k + 1) * interval + rng.uniform(-0.15, 0.15) * interval, s0 + 0.001, s1 - 0.001))\n\n"
            "# 2. T1041 outbound exfiltration strictly >= 2x-10x persistent C2 beacon median\n"
            "if tier == 'noisy':\n"
            "    fb_ovr = int(round(c2_med_fb * rng.uniform(4.0, 10.0)))\n"
            "    pkts, dur = int(rng.integers(85, 220)), float(rng.uniform(0.8, 6.0))\n"
            "else:\n"
            "    fb_ovr = int(round(c2_med_fb * rng.uniform(2.0, 3.8)))\n"
            "    pkts, dur = int(rng.integers(32, 70)), float(max(0.25, float(donor['duration_sec']) * rng.uniform(1.2, 2.8)))\n\n"
            "# 3. T1498.001 sustained flood strictly inside physical NIC limits\n"
            "if tier == 'noisy':\n"
            "    pkts = int(rng.integers(300, 1800))\n"
            "    pps = float(rng.uniform(350.0, 4000.0))\n"
            "    dur = float(np.clip(pkts / pps, 0.4, 5.0))\n"
            "else:\n"
            "    pkts, dur = int(rng.integers(60, 180)), float(rng.uniform(1.0, 6.0))\n"
            "```"
        ),
        category="audit_debugging_reasoning",
        tags=["beacon_cv", "T1041_volume", "T1498_nic_wire_speed"],
    ))

    examples.append(_example(
        user_msg=(
            "Give me the complete Service-to-MITRE ATT&CK v20.1 Discovery Matrix and reasoning protocol "
            "for mapping an unseen enterprise benign baseline (TCP/UDP/ICMP) into a hierarchical Attack Tree "
            "and reusable Python synthesis primitives."
        ),
        think=(
            "To generalize zero-shot to any unseen corporate topology, the agent must follow a deterministic "
            "5-stage reasoning chain: (1) chronological 70/15/15 split-first profiling strictly on train_df; "
            "(2) protocol & enterprise service discovery across TCP, UDP, and ICMP (gating every pair on n_train >= 2); "
            "(3) causal DAG Attack Tree wiring (non_root_parent_ratio == 1.0) with disjoint RFC1918 footholds; "
            "(4) ~11.5% / 9.8% / 8.2% prevalence budgeting with >=10 test rows/node; "
            "(5) wire-faithful flow synthesis with universal interleaved noisy-vs-stealth separation and vectorized invariant checks."
        ),
        assistant_answer=(
            f"{playbook}\n\n---\n\n### Reusable Gold Reference Primitives\n```python\n{gold_patterns}\n```"
        ),
        category="playbook_and_primitives_distillation",
        tags=["discovery_matrix", "gold_primitives", "full_reasoning_protocol"],
    ))

    examples.append(_example(
        user_msg=(
            "In a new benign capture, `ICMP` traffic exists (`dst_port == 0`, 24 rows in benign train across 4 internal servers) "
            "and `TCP :5985` (WinRM), `UDP :5060` (SIP VoIP), and `TCP :3306` (MySQL) are also observed. "
            "How should I integrate them into the Attack Tree without causing invariant or categorical leakage?"
        ),
        think=(
            "1. `ICMP` (`n_train >= 2` across 4 internal servers): Add Stage-1 `N1_HOST_DISC` (`T1018` Remote System Discovery, `TA0007`, protocol=`ICMP`). CRITICAL invariant: ICMP has NO Layer-4 ports, so `build_flow()` MUST set `src_port = 0` and `dst_port = 0` and all 6 TCP flags `= 0`. Leaving `src_port = rng.integers(32768, 60999)` breaks ICMP protocol physics!\n"
            "2. `UDP :5060` (SIP VoIP) and `TCP :3306` (MySQL): Add them to `N2_SVC_SCAN` (`T1046` Network Service Discovery, protocol=`TCP/UDP`) alongside AD/SMB/Web endpoints so port scanning reflects the real multi-service enterprise attack surface.\n"
            "3. `TCP :5985` (WinRM): Verify `n_train >= 3` on `(TCP, dst_ip, 5985)`. If present, add Stage-4 `N6B_WINRM_LAT` (`T1021.006` Windows Remote Management, `TA0008`, `parent_id = N5_PW_SPRAY`, `gate = OR`), noisy `35-110 pkts`, stealth donor-anchored `+-20%`.\n"
            "4. Verify every added technique via `mitre_get_technique` and ensure zero self-traffic (`src_ip != dst_ip`) via `pick_foothold(split, dst_ip, k)`."
        ),
        assistant_answer=(
            "### Integrating ICMP, WinRM, SIP VoIP & MySQL Cleanly\n"
            "- **`T1018` (Remote System Discovery, `ICMP`, Stage 1):** Target the train-observed internal ICMP servers (`dst_port = 0`), ALWAYS enforce **`src_port = 0`**, `dst_port = 0`, and all 6 TCP flags `= 0`. Noisy: `5–12 pkts` (`0.05–1.2s`); stealth: donor-anchored `±20%`.\n"
            "- **`T1046` (Network Service Discovery, `TCP/UDP`, Stage 1, `parent_id = N1_HOST_DISC`):** Include `('UDP', sip_ip, 5060)` and `('TCP', db_ip, 3306)` in `target_service_pairs` alongside `:88`, `:389`, `:445`, `:443` with brief `2–8 pkt` probes (`< 0.35s`).\n"
            "- **`T1021.006` (Windows Remote Management, `TCP :5985`, Stage 4, `parent_id = N5_PW_SPRAY`):** Target strictly `('TCP', winrm_ip, 5985)` verified in `train_df`; noisy: `35–110 pkts`, stealth: donor-anchored `±20%`.\n"
            "- Verify `T1018`, `T1046`, and `T1021.006` with `mitre_get_technique` and keep `src_ip != dst_ip` on every generated row."
        ),
        category="protocol_extension_reasoning",
        tags=["ICMP", "T1018", "WinRM", "T1021.006", "SIP_VoIP", "MySQL"],
    ))

    return examples


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--out", default=r"C:\llama-cpp\data\training\mitre_ids_reasoning_sft.jsonl")
    ap.add_argument("--f02-tree", default="")
    ap.add_argument("--f02-gen", default="")
    ap.add_argument("--f05-tree", default="")
    ap.add_argument("--f05-gen", default="")
    ap.add_argument("--f01-tree", default="")
    ap.add_argument("--f01-gen", default="")
    args = ap.parse_args()

    def _opt(s: str) -> Path | None:
        return Path(s) if s else None

    examples = build_corpus(
        repo_root=Path(args.repo_root),
        f02_tree=_opt(args.f02_tree),
        f02_gen=_opt(args.f02_gen),
        f05_tree=_opt(args.f05_tree),
        f05_gen=_opt(args.f05_gen),
        f01_tree=_opt(args.f01_tree),
        f01_gen=_opt(args.f01_gen),
    )
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        for ex in examples:
            f.write(json.dumps(ex, ensure_ascii=False) + "\n")

    total_chars = sum(len(json.dumps(ex, ensure_ascii=False)) for ex in examples)
    print(f"Exported {len(examples)} SFT reasoning examples ({total_chars:,} chars, ~{total_chars // 4:,} tokens) -> {out_path}")
    for i, ex in enumerate(examples, 1):
        c = sum(len(m["content"]) for m in ex["messages"])
        print(f"  [{i}] {ex['category']:35s} | {c:6d} chars | tags={ex['tags']}")


if __name__ == "__main__":
    main()
