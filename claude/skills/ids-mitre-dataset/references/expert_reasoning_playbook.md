# Expert MITRE ATT&CK v20.1 NIDS Threat-Modeling & Reasoning Playbook

This playbook distills battle-tested NIDS dataset engineering methods verified across multiple corporate topologies (`family-01`, `family-02`, `family-05`). Follow this reasoning protocol step-by-step on **every** new benign baseline so the resulting dataset achieves research-grade realism, balanced multi-class coverage, and authentic noisy-vs-stealth difficulty separation.

---

## 1. One-Pass Topology & Wire-Physics Profiling Reasoning

Before picking a single MITRE technique, run ONE concise Python profiling script on the **chronological `train` split (`df.iloc[:int(0.70*n)]`)** to answer six questions:
1. **Protocol inventory:** Are `TCP`, `UDP`, AND `ICMP` present in benign `train`? (Never drop `ICMP` if `n_train >= 2` across internal hosts!)
2. **Real service inventory:** Which `(protocol, dst_ip, dst_port)` pairs have `n_train >= 2`? Group them into:
   - *Active Directory / Identity:* Kerberos `:88`, LDAP `:389`/`:636`, SMB `:445`, DNS `:53`
   - *Enterprise Applications / Infra:* ERP/Web `:443`/`:8443`/`:80`, Mail `:993`/`:587`/`:25`, Databases `:3306`/`:5432`, File/FTP `:21`, VoIP `:5060`, Syslog `:514`, SNMP `:161`, Remote Admin `:5985` (WinRM), `:3389` (RDP), `:22` (SSH), Internal Proxy `:3128`/`:8080`/`:8888`/`:1080`
   - *External (non-RFC1918) endpoints:* External HTTPS/HTTP (`:443`/`:80`), External DNS resolvers (`:53`)
3. **Internal RFC1918 foothold pool:** List all internal RFC1918 benign `src_ip` hosts (`10.x`, `172.16-31.x`, `192.168.x`) that map to a single consistent `vlan_id`. Partition **disjoint** foothold lists for `train`, `val`, and `test` (4–6 internal hosts per split across multiple VLANs, `0` overlap across splits, never picking an external IP).
4. **SPAN mirror directionality:** Check `(train_df.bwd_pkts == 0).mean()`. On unidirectional SPAN captures (`bwd_pkts == 0` for most/all flows), NEVER invent `bwd_pkts > 0` when the sampled donor has `bwd_pkts == 0`.
5. **TCP flag & packet-length conventions:** Record per-service medians of `total_pkts`, `duration_sec`, `fwd_bytes`, `pkt_len_min/mean/max/std`, `tcp_psh_cnt / total_pkts`, `tcp_ack_cnt / total_pkts`, and `tcp_urg_cnt` (almost always `0`).
6. **Micro-burst IAT ratios:** Notice how real TCP flows have `iat_min_ms / iat_mean_ms` down to `1e-5` and `iat_max_ms / iat_mean_ms` up to `total_pkts - 1`. Never floor `r_min` or cap `r_max` arbitrarily.

---

## 2. Enterprise Service-to-MITRE ATT&CK v20.1 Discovery Matrix

Map EVERY verified benign-`train` (`n_train >= 2`) capability into a rich, multi-protocol Attack Tree (typically **8–12 verified techniques** across **5–6 tactics**):

| Stage | Observed in Benign `train` (`n_train >= 2`) | ATT&CK v20.1 ID & Tactic | Modeling Rule |
|---|---|---|---|
| **1** | `ICMP` (`dst_port == 0`) to `>= 2` internal hosts | **`T1018`** Remote System Discovery (`TA0007`) | Include whenever ICMP exists! Set `src_port = 0`, `dst_port = 0`, all TCP flags `0`. |
| **1** | Diverse internal `TCP` + `UDP` ports (incl. DB `:3306`/`:5432`, VoIP `:5060`, SNMP `:161`, AD `:88`/`:389`/`:445`, Web `:443`) | **`T1046`** Network Service Discovery (`TA0007`) | Brief probes ONLY (`1–10 pkts`, `dur < 0.8s`), probing `>= 4` diverse internal endpoints across TCP + UDP. |
| **2** | Internal LDAP (`TCP :389` or `:636`, `n_train >= 5`) | **`T1087.002`** Domain Account (`TA0007`) | Bulk AD directory query bursts (`noisy: 22–56 pkts`) vs donor-anchored subtle LDAP (`stealth`). |
| **3** | Internal Kerberos KDC (`TCP` or `UDP :88`, `n_train >= 5`) | **`T1558.003`** Kerberoasting (`TA0006`) | TGS-REQ ticket harvesting bursts (`noisy: 14–35 pkts`) vs donor-anchored low-rate requests (`stealth`). |
| **3** | Real auth/app TCP services (`:445`, `:443`, `:8443`, `:993`, `:22`, `:3389`, `:5432`, `:3306`, `:389`) | **`T1110.003`** Password Spraying (`TA0006`) | Compact repeated auth bursts (`noisy: 14–36 pkts`, ~30% RST) across 2–3 auth services vs donor-anchored stealth. Never target `:53`/`:123`. |
| **4** | Internal SMB (`TCP :445`, `n_train >= 5`) | **`T1021.002`** SMB/Windows Admin Shares (`TA0008`) | TCP `:445` ONLY; substantive share traversal (`noisy: 55–145 pkts`, `median bytes > T1046`) vs donor-anchored `>=12 pkts` stealth. |
| **4** | Internal WinRM (`TCP :5985`), RDP (`:3389`), or SSH (`:22`) | **`T1021.006`** / **`T1021.001`** / **`T1021.004`** (`TA0008`) | Include ONLY if that exact port exists in benign `train` (`n_train >= 3`)! |
| **4–5** | Internal HTTP Proxy (`TCP :3128`/`:8080`/`:8888`/`:1080`, `n_train >= 3`) | **`T1090.001`** Internal Proxy (`TA0011`) | MUST target the real proxy port (never `:443` when proxy port exists); skip cleanly if no proxy port exists. |
| **5** | External non-RFC1918 Web (`TCP :443`/`:80`, `n_train >= 5`) | **`T1071.001`** Web Protocols (`TA0011`) | Persistent external C2 endpoint on a **periodic ±15% jitter beacon grid** (`CV ≈ 0.08–0.18`). |
| **5** | External (preferred) or internal DNS (`UDP :53`) | **`T1071.004`** DNS (`TA0011`) | Periodic ±15% beacon grid (`CV ≈ 0.08–0.18`); `noisy` elevates encoded DNS payload (`3–11 pkts`, `pkt_len_mean 210–380 B`); `stealth` stays donor-like (`±20%`). |
| **6** | **EXACT SAME `(dst_ip, dst_port)` as `T1071.001`** | **`T1041`** Exfiltration Over C2 Channel (`TA0010`) | Chronologically after C2 (`stage 6`), `noisy` `4–10×` C2 beacon median `fwd_bytes` (`80–220 pkts`), `stealth` trickle `2.0–3.8×` (`30–68 pkts`). |
| **6** | Distinct unencrypted internal/external service (`TCP :80`, `:21`, `:587`, `:25`, `:631`) | **`T1048.003`** Exfiltration Over Unencrypted Non-C2 Protocol (`TA0010`) | NEVER share endpoint with `T1041`! `noisy` bulk staging (`70–200 pkts`) vs donor-anchored `stealth`. |
| **6** | High-value **internal corporate** services (e.g. ERP `:443` + internal DNS `UDP :53` or SMB `:445`) | **`T1498.001`** Direct Network Flood (`TA0040`) | Target **internal corporate infrastructure** (prefer TCP + UDP mix), NEVER flood your own external C2! `noisy`: `300–1800 pkts`, `350–4000 pps`, `0.4–5.0s`; `stealth`: pulse degradation `60–180 pkts`, `1.0–6.0s`. |

**Critical Grounding Principle:** Verify EVERY selected technique ID with `mitre_get_technique` BEFORE finalizing `output/attack_tree.json`. Never invent services missing from benign `train`.

---

## 3. Causal Hierarchical Attack Tree Design

A research-grade Attack Tree is a **causal DAG**, NEVER a flat star under `ROOT`:
- Stage 1 (`parent_id: "ROOT"`): `N1_HOST_DISC` (`T1018`, if ICMP exists) → `N2_SVC_SCAN` (`T1046`, `parent_id: "N1_HOST_DISC"` or `"ROOT"`, `gate: "AND"`).
- Stage 2 (`parent_id: "N2_SVC_SCAN"`): `N3_AD_ENUM` (`T1087.002`, if LDAP exists).
- Stage 3: `N4_KERBEROAST` (`T1558.003`, `parent_id: "N3_AD_ENUM"`, `gate: "OR"`) and `N5_PW_SPRAY` (`T1110.003`, `parent_id: "N2_SVC_SCAN"`, `gate: "OR"`).
- Stage 4: `N6_SMB_LAT` (`T1021.002`, `parent_id: "N4_KERBEROAST"` or `"N5_PW_SPRAY"`, `gate: "AND"`) + optional `N6B_WINRM` (`T1021.006`, `parent_id: "N5_PW_SPRAY"`).
- Stage 5 (`parent_id: "N6_SMB_LAT"`): `N7_WEB_C2` (`T1071.001`, `gate: "OR"`), `N8_DNS_C2` (`T1071.004`, `gate: "OR"`), optional `N7B_PROXY` (`T1090.001`).
- Stage 6:
  - `N9_EXFIL_C2` (`T1041`, `parent_id: "N7_WEB_C2"`, `gate: "AND"`) — causal child of Web C2!
  - `N10_EXFIL_ALT` (`T1048.003`, `parent_id: "N6_SMB_LAT"`, `gate: "OR"`).
  - `N11_IMPACT` (`T1498.001`, `parent_id: "N6_SMB_LAT"`, `gate: "OR"`).

Result: `non_root_parent_ratio == 1.0`, clean multi-branch `AND`/`OR` semantics, and strict chronological stage ordering `stage 1 < stage 2 < ... < stage 6` inside every split's benign `[min_ts, max_ts]` window.

---

## 4. Attack Prevalence & Per-Node Split Budget Formula

**Anti-Pattern to Avoid:** Never pick tiny arbitrary counts like `(20, 4, 3)` on a 9,000-row baseline — that collapses prevalence to `<4%` and leaves only `3` test rows per class (noisy, unreliable multi-class F1).

**Exact Formula (Compute Directly From Benign Split Sizes `n_tr`, `n_va`, `n_te` and Leaf Count `M`):**
- Target attack prevalence: **`train ≈ 11.5%`**, **`val ≈ 9.8%`**, **`test ≈ 8.2%`** (strictly **`train >= val >= test`**):
  - `total_tr = max(M * 18, int(round(n_tr * 0.130)))`  → `train` rate `≈ 0.130 / 1.130 = 11.5%`
  - `total_va = max(M * 4,  int(round(n_va * 0.108)))`  → `val` rate   `≈ 0.108 / 1.108 = 9.7%`
  - `total_te = max(M * 4,  int(round(n_te * 0.090)))`  → `test` rate  `≈ 0.090 / 1.090 = 8.3%`
- On medium/large baselines (`n >= 5,000`), ensure **`test_n >= 10` per leaf node** (`>= 6` when `2,000 <= n < 5,000`, `>= 3` when `n < 2,000`).
- Give C2 beacon nodes (`T1071.001`, `T1071.004`) ~15% higher weight so their periodic beacon grid has plenty of samples per split (`test >= 12–14`).
- Make every node's `(train_n, val_n, test_n)` **even or balanced** so `noisy` and `stealth` tiers each get ~50% of rows in every split.

---

## 5. The True Noisy-vs-Stealth Separation Law (CRITICAL!)

**Most Common Failure Mode:** Writing `tier = "noisy" if k < noisy_n else "stealth"` AND forgetting to branch on `tier` inside each technique — resulting in `stealth_vs_benign_auc >= 0.99` (or `stealth > noisy`!).

**Mandatory Two-Part Rule:**
1. **Interleave Tiers Across Time:** ALWAYS assign `tier = "noisy" if (k % 2 == 0) else "stealth"` (NEVER `k < noisy_n` which groups noisy in the first half of the stage window and stealth in the second!).
2. **Branch EVERY Technique Explicitly on `tier`:**
   - **Standard Donor-Anchored Stealth** (applies to `T1018`, `T1087.002`, `T1558.003`, `T1110.003`, `T1021.*`, `T1090.*`, `T1071.001`, `T1071.004`, `T1048.003`):
     - `pkts = max(1, int(round(donor.total_pkts * rng.uniform(0.85, 1.20))))` (floor `>= 12` for `T1021.002`)
     - `dur  = float(donor.duration_sec) * rng.uniform(0.85, 1.20)`
     - Exact donor `pkt_len_min`, `pkt_len_max`, `pkt_len_std`; `pkt_len_mean` within `±6%` clamped to `[pl_min, pl_max]`
     - Exact SPAN `bwd_pkts` fidelity, RFC 9293 donor TCP flag ratios (`rst = donor.tcp_rst_cnt`), unclamped donor IAT shape ratios
     - **Why this works:** Stealth flows live inside the true benign marginal distributions while still preserving attack semantics (e.g., periodic C2 cadence, causal campaign stage, foothold correlation) — producing **`stealth_vs_benign_auc ≈ 0.80–0.94`** (well below `0.985`!).
   - **Three Special-Semantics Stealth Tiers:**
     - `T1046` Discovery: `noisy` = `3–8 pkts`, `0.001–0.25s`, 45% TCP `rst=1`; `stealth` = `2–5 pkts`, `min(donor.duration_sec, 0.35s)`, `rst=0`.
     - `T1041` Exfil Over C2: `noisy` = `4.0–10.0×` C2 beacon median `fwd_bytes` (`85–220 pkts`, `0.8–6.0s`); `stealth` = `2.0–3.8×` C2 beacon median (`32–70 pkts`, `max(0.25, donor.dur * U(1.2, 2.8))`).
     - `T1498.001` Direct Network Flood: `noisy` = `300–1800 pkts` at `350–4000 pps` (`0.4–5.0s`); `stealth` = pulse/low-rate degradation `60–180 pkts` over `1.0–6.0s`.
   - **Target Grading Band:** `noisy_vs_benign_auc` in `0.94–0.99`, `stealth_vs_benign_auc` in `0.78–0.94`, with **`noisy_vs_benign_auc > stealth_vs_benign_auc` by at least `+0.02`**!

---

## 6. Wire-Level Physics & Hard Invariants Checklist

1. **MTU-Safe `fwd_bytes_override`:** When overriding `fwd_bytes` (e.g., `T1041`), if `(fwd_bytes + bwd_bytes) / tp > 1518.0`, increase `tp = ceil((fwd_bytes + bwd_bytes) / min(1450.0, pl_max))` so Ethernet MTU `<= 1518 B` and `pkt_len_mean = total_bytes / total_pkts` NEVER contradict each other!
2. **Exact 802.1Q Frame Lengths:** Copy donor `pkt_len_min`, `pkt_len_max`, `pkt_len_std` verbatim. Never jitter `pkt_len_min`/`pkt_len_max` by `U(0.9, 1.1)`. For single-packet flows (`tp == 1, bwd_pkts == 0`), enforce `pkt_len_min = pkt_len_max = fwd_bytes`, `pkt_len_mean = float(fwd_bytes)`, `pkt_len_std = 0.0`, `iat_* = 0.0`.
3. **ICMP Port & Flag Fidelity:** If `proto == "ICMP"`, ALWAYS set `src_port = 0`, `dst_port = 0`, and all 6 TCP flags `= 0`. For TCP/UDP, sample `src_port` in `32768–60999`.
4. **SPAN `bwd_pkts == 0` Fidelity:** If `donor.bwd_pkts == 0`, force `bwd_pkts = 0, bwd_bytes = 0`.
5. **RFC 9293 TCP Flags:** Scale `tcp_ack_cnt` and `tcp_psh_cnt` from `donor.tcp_* / donor.total_pkts` (`syn/fin/rst` anchored to donor, `urg = 0`).
6. **Unclamped Donor IAT Ratios:** For `tp >= 2`: `iat_mean = dur * 1000 / (tp - 1)`; `r_min = d.iat_min_ms / d.iat_mean_ms`, `r_max = d.iat_max_ms / d.iat_mean_ms`, `r_std = d.iat_std_ms / d.iat_mean_ms`; multiply by `U(0.85, 1.15)` and clip ONLY by mathematical bounds `[0, iat_mean]` and `[iat_mean, dur * 1000]`.
7. **Physical NIC Ceiling:** For `tp >= 5`, ensure `dur >= tp / 120_000` and if `total_bytes / dur > 1.0e9`, extend `dur = max(dur, total_bytes / 5.0e8)` BEFORE computing IATs.
8. **Scope Asserts to `att` ONLY:** Never modify or run strict float asserts on raw PCAP benign rows; verify benign integrity with `all(b_check[c].equals(df[c]) for c in df.columns)`.

---

## 7. Quantitative Audit Failure → 1-Step Fix Lookup

| Audit Flag / Symptom | Root Cause | Immediate 1-Step Fix |
|---|---|---|
| `stealth_vs_benign_auc >= 0.985` or `stealth > noisy` | Missing `if tier == "stealth":` branch, or stealth using noisy packet/duration ranges | Apply Section 5 donor-anchored stealth (`±15–20%` `pkts`/`dur`) to ALL non-probe/exfil/flood techniques and interleave `k % 2 == 0`. |
| `behavioral_rf_composite >= 0.995` | Top RF feature leaked (`bwd_pkts`, `pkt_len_max > 1518`, floored `iat_min_ms`, `tcp_psh_cnt = pkts - 2`) | Print benign vs stealth vs noisy quantiles on top-5 RF features; fix the single mismatched wire-physics rule in `build_flow()`. |
| `low_attack_prevalence` (`train < 6%`) | Hardcoded tiny `split_counts` on a large baseline | Use Section 4 budget formula (`total_tr = round(n_tr * 0.13)` → `~11.5% / 9.8% / 8.2%`). |
| `beacon_interval_cv > 0.35` | Used `rng.uniform(s0, s1)` instead of periodic grid, or split noisy/stealth onto separate grids | Schedule ALL `K` beacons in `(split, campaign_id)` on ONE periodic grid `s0 + (k+1)*interval + U(-0.15,0.15)*interval`. |
| `T1041 < 1.5x C2` | Stealth `T1041` forgot `fwd_bytes_override` or C2 median was higher than expected | Compute `c2_med_fb` from actual `T1071.001` donor pool; set `noisy 4–10×` and `stealth 2.0–3.8×` via MTU-safe `fwd_bytes_override`. |
| `unseen_service_pairs` or `orphan_nodes` | Target service had `< 2` rows in benign `train` (existed only in `val`/`test`) | Gate EVERY target pair on `len(train_df[...]) >= 2` BEFORE writing `attack_tree.json`. |
| `Split temporal leakage` | Used full `df` timestamps instead of each split's own `[min_ts, max_ts]` | Compute `split_windows[sp]` strictly from that split's benign rows and clip `ts` inside `[s0 + 0.001, s1 - 0.001]`. |

---

## 8. Worked Multi-Topology Reasoning Summaries

- **Topology A (`family-01`, `192.168.0-4.x`, 5,330 flows, no proxy):** Benign `train` has Kerberos `:88`, LDAP `:389`, SMB `:445`, Postgres `:5432`, FTP `:21`, external HTTPS `:443`, internal DNS `:53`, `ICMP`. No proxy port → skip `T1090.001`; include `T1018` (ICMP) + `T1046` + `T1087.002` + `T1558.003` + `T1110.003` + `T1021.002` + `T1071.001` (external `:443`) + `T1071.004` (`:53`) + `T1041` (same external `:443`) + `T1048.003` (FTP `:21`) + `T1498.001` (internal HTTPS/DNS).
- **Topology B (`family-05`, `192.168.64-68.x`, 3,806 flows, Squid Proxy `:3128`):** Benign `train` has Squid `:3128`, SMB `:445`, external HTTPS `:443`, external DNS `:53`, HTTP `:80`, IPP `:631`. Include **`T1090.001`** strictly on `:3128`, `T1071.001` + `T1041` on external `:443`, `T1071.004` on external `:53`, `T1048.003` on `:80`/`:631`, and `T1498.001` on internal `:443`/`:53`.
- **Topology C (`family-02`, `172.16.0.0/16`, 9,454 flows, Enterprise AD + VoIP + MySQL + WinRM + ICMP):** Benign `train` has 6 VLANs, `ICMP`, Kerberos `:88`, LDAP `:389`, SMB `:445`, WinRM `:5985`, MySQL `:3306`, SIP VoIP `:5060`, IMAPS `:993`, SMTP `:587`, HTTP `:80`, ERP `:443`, external HTTPS `:443`, external DNS `:53`. Build 11–12 node Attack Tree spanning all 3 protocols (`TCP + UDP + ICMP`), scale `split_counts` to `~1,177` attacks (`11.07%` overall: `train 11.7% / val 10.4% / test 8.6%`), and enforce per-technique noisy-vs-stealth separation (`noisy RF ~0.985`, `stealth RF ~0.90–0.94`).
