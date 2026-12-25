---
name: ids-mitre-dataset
description: Research-grade workflow to inspect PCAP/tabular benign IDS baselines, design hierarchical MITRE ATT&CK v20.1 Attack Trees grounded in train-observed topology, synthesize wire-faithful per-technique attack flows (with disjoint internal footholds, periodic C2 beacons, and physically realistic NIC rates), and pass 3-layer schema, leakage, Attack Tree coverage, and per-technique behavioral ML audits using mitre-ids MCP tools. Trigger on /ids-etiketle or any IDS dataset labeling/augmentation task.
---

# Research-Grade IDS Dataset Synthesis & MITRE ATT&CK Labeling

Build realistic, statistically faithful, MITRE ATT&CK v20.1 labeled IDS training and evaluation datasets on top of an existing benign baseline—explicitly avoiding legacy benchmark flaws (single-attacker-IP bias, external IPs posing as internal footholds, fabricated or orphan service pairs, flat Attack Trees, uniform non-periodic "beacons", physically impossible NIC flood rates, port scans shaped like bulk downloads, IAT-duration physics errors, and trivially separable synthetic distributions).

## Scope & Defensive Boundaries
- Operate strictly in **offline ML data engineering & telemetry/feature synthesis** (PCAP flow extraction, NetFlow/Zeek/Suricata tabular flows, HTTP/WAF logs, Host/Sysmon structured telemetry).
- Synthesize **behavioral feature distributions, session timelines, and anonymized telemetry records** for IDS training and evaluation—never live exploit code, weaponized malware, or active attacks against real hosts.

---

## 5-Phase Engineering Workflow

### Phase 1: Profile Benign Baseline & Enforce Split-First Discipline
1. Inspect the user's benign input first:
   - If `.pcap` / `.pcapng` file or directory, call `pcap_inspect` then `pcap_to_flows` to extract a clean bidirectional NIDS flow table (`.parquet` / `.csv`).
   - If tabular/log (`.csv`, `.parquet`, `.jsonl`, `.json`), call `dataset_inspect`.
   - **Profiling Efficiency Rule:** Combine chronological `train` split service availability, VLAN→host mapping, TCP flag ratios, `bwd_pkts` ratio, packet-length quantiles, and `iat_min_ms` quantiles into **1–2 concise Python profiling calls**.
2. **Strict Anti-Leakage Split-First Rule:**
   - Sort benign rows chronologically by `flow_start_ts` and partition into **`train` (70%) / `val` (15%) / `test` (15%)** **BEFORE** fitting any calibration statistics or selecting Attack Tree targets.
   - Calibrate ALL attack parameters and donor pools **from the benign `train` split ONLY**.
   - **Train-Split Service Gate (CRITICAL):** Check `(protocol, dst_ip, dst_port)` row counts **inside benign `train`** BEFORE finalizing the Attack Tree! NEVER include a service pair in `attack_tree.json` if it has `0` donor rows in benign `train` (otherwise that node becomes an orphan!).
3. **Zero Metadata / Topology / Foothold Leakage Rules:**
   - **Internal RFC1918 Footholds Only:** Select compromised victim/attacker footholds strictly from **internal RFC1918 benign `src_ip` hosts** (`10.x`, `172.16-31.x`, `192.168.x`) spanning multiple VLANs—NEVER pick an external IP (e.g. `198.18/19.x` or public IP) as a compromised internal workstation!
   - **Disjoint Per-Split Footholds:** Assign **completely disjoint internal foothold `src_ip` sets** to `train`, `val`, and `test` (`0` overlap across splits) with **zero self-traffic (`src_ip != dst_ip`)** and each `src_ip`'s **exact benign `vlan_id`**.
   - **Service-Pair Topology Fidelity:** All non-discovery techniques MUST target real benign-`train`-observed `(protocol, dst_ip, dst_port)` service pairs. Never swap a dedicated service onto the wrong port (e.g., if benign `train` has a real HTTP proxy on `:3128`/`:8080`/`:8888`/`:1080`, `T1090.001` MUST target that proxy port, not generic `:443`!).
   - Keep `split` attack prevalence realistic: **`train >= val >= test`** (e.g., `train ~11–14%`, `val ~9–11%`, `test ~7–10%`).

### Phase 2: Hierarchical MITRE ATT&CK v20.1 Attack Tree & Per-Technique NIDS Semantics
1. Verify EVERY chosen `Network Traffic Flow` technique ID against official local STIX `v20.1` via `mitre_get_technique` (never guess IDs). Cover BOTH TCP and UDP grounded strictly in benign-`train`-observed services.
2. **True Hierarchical Attack Tree (`output/attack_tree.json` + `output/attack_tree.md`):**
   - Write BOTH `output/attack_tree.json` AND `output/attack_tree.md` together in Phase A (right after verifying techniques via `mitre_get_technique`, BEFORE writing the generator script!).
   - Define a root objective (`ROOT`) with multiple causal branches and explicit `AND`/`OR` gates where **post-Stage-1 leaf nodes link to their causal earlier-stage `parent_id`** (e.g., `N1_RECON (parent=ROOT)` → `N2_CRED (parent=N1_RECON)` → `N3_SMB (parent=N2_CRED)` → `N4_WEB_C2 / N5_PROXY / N7_DNS_C2 (parent=N3_SMB)` → `N6_EXFIL_C2 (parent=N4_WEB_C2)` & `N8_EXFIL_ALT (parent=N3_SMB)` & `N9_IMPACT (parent=N3_SMB)` — **NEVER** point every node flatly to `ROOT`!).
   - Every leaf node MUST specify: `node_id`, `parent_id`, `branch`, `stage_order`, `gate`, verified `mitre_tactic_id`, `mitre_tactic_name`, `mitre_technique_id`, `mitre_technique_name`, `protocol`, `target_service_pairs` (all verified in benign `train`!), and `noisy`/`stealth` behavioral profiles.
   - **1:1 Tree ↔ Dataset Coverage Across Every Split:** Assign explicit deterministic per-node split counts (e.g., `(train_n, val_n, test_n)` with every split `>= 2`, NEVER zero-prone `rng.multinomial`!) so EVERY leaf node in `attack_tree.json` emits rows in `train`, `val`, AND `test`, and link every row via `attack_tree_node_id` & `attack_tree_branch` (`"NONE"` on benign rows).
3. **Per-Technique Physical & Protocol Semantics Playbook (CRITICAL — Every Technique Must Look Like Its Real Attack!):**
   - **`T1046` (Network Service Discovery):** Probe **`>= 2` distinct internal `(dst_ip, dst_port)` endpoints** using **brief, low-packet probes** (`total_pkts` in `1–10`, median `<= 10`, `duration_sec < 0.8s`, small control/banner bytes, optional realistic `tcp_rst_cnt = 1` on TCP rejected probes). NEVER multiply a 40-packet donor into a 70-packet 14-second session!
   - **`T1110` / `T1110.003` (Brute Force / Password Spraying):** Target real auth/app TCP services (`:445`, `:389`, `:88`, `:443`, `:8443`, `:5432`, `:22`, `:21`, `:3389` — never `:53`/`:123`) with repeated compact auth exchanges (`6–35 pkts`, realistic `tcp_rst_cnt` on occasional failed attempts).
   - **`T1021.002` (SMB/Windows Admin Shares):** TCP port `445` ONLY; substantive share traversal / remote execution sessions (`median total_pkts >= 12`, `median total_bytes > T1046 median total_bytes`, donor-anchored wire physics). Similarly `T1021.001` (`:3389`), `T1021.004` (`:22`), `T1021.006` (`:5985`) ONLY when present in benign `train`.
   - **`T1090` / `T1090.001` (Internal Proxy):** MUST target the real benign-`train`-observed proxy port (`:3128`/`:8080`/`:8888`/`:1080`) when present!
   - **`T1071.001` (Web Protocols C2, TCP `:443`/`:80`/`:8443`) & `T1071.004` (DNS C2, UDP `:53`):**
     - **External C2 Realism:** Whenever benign `train` contains external (non-RFC1918) `:443`/`:80` destinations, `T1071.001` (and `T1041`) MUST target a real benign-`train`-observed **external** web endpoint (not an internal ERP/app server!). Similarly prefer an external resolver `:53` for `T1071.004` when observed in benign `train`.
     - **True Periodic Beaconing (`CV ≈ 0.08–0.20 <= 0.35`):** Inside each `(split, campaign_id)` stage window `[s0, s1]`, schedule the campaign's `K` beacons on a fixed periodic grid with ±15% jitter: `interval = (s1 - s0) / (K + 1); ts_k = s0 + (k + 1) * interval + rng.uniform(-0.15, 0.15) * interval` — NEVER use `rng.uniform(s0, s1)`!
     - **`T1071.004` DNS C2 Tunneling:** `noisy` flows MUST carry elevated encoded DNS payload/query activity (`noisy median total_bytes >= 1.5×` benign DNS median, e.g., `2–12 pkts` with `pkt_len_mean` up to `180–420 B` and `duration_sec` `0.002–0.5s` for multi-packet bursts); `stealth` stays close to donor DNS flows.
   - **`T1041` (Exfiltration Over C2 Channel):** MUST use the **EXACT SAME persistent `(dst_ip, dst_port)`** as `T1071.001` (or `T1071.004`), chronologically AFTER C2 establishment (`stage_order` higher), AND carry **substantively larger outbound volume (`median fwd_bytes >= 2.0×` C2 beacon median `fwd_bytes`)**!
   - **`T1048.003` (Exfiltration Over Unencrypted Non-C2 Protocol):** MUST target a **distinct** unencrypted train-observed service (e.g., FTP `:21`, HTTP `:80`, or alt UDP `:53` distinct from `T1041`) with elevated outbound transfer bytes.
   - **`T1498.001` (Direct Network Flood):** Sustained high-volume flood targeting a real train-observed service: `noisy` median **`total_pkts >= 150`** over a **realistic sustained `duration_sec` (`0.2s – 10.0s`)**, strictly obeying **physical NIC wire speed (`pkts_per_sec` in `200 – 25,000 pps`, ALWAYS `<= 200,000 pps` and `bytes_per_sec <= 1.25e9 B/s`)** — NEVER multiply packets by 10,000× onto a `0.00004s` donor duration!
4. **Chronological Kill-Chain Ordering:** Within each campaign, earlier `stage_order` slices precede later stages (`s0 + (stage-1)*slice .. s0 + stage*slice`), all strictly inside that split's benign `[min_ts, max_ts]` window.

### Phase 3: Wire-Level Fidelity & Hard Invariant Enforcement
- **Safe Donor Sampling & Real Wire Physics:**
  - Always index donor pools with `donor = df.iloc[int(rng.choice(pool))]` (NEVER `df.iloc[rng.integers(0, len(pool))]`!). Never force an artificial `duration_sec` floor (`1e-4`) onto benign-anchored stealth flows.
  - **Strict `bwd_pkts` / `bwd_bytes` Donor Fidelity (CRITICAL on SPAN Mirrors!):** If `donor['bwd_pkts'] == 0`, ALWAYS keep `bwd_pkts = 0` and `bwd_bytes = 0`! NEVER invent synthetic `bwd_pkts > 0` when benign SPAN flows are predominantly unidirectional (`bwd_pkts == 0`), or `bwd_pkts`/`bwd_bytes` alone will push `stealth_vs_benign_auc` to `1.0`! Only generate `bwd_pkts > 0` proportionally when `donor['bwd_pkts'] > 0`.
  - **Real TCP Flag Overlap (RFC 9293):** `ACK` is set simultaneously on `PSH+ACK` and `FIN+ACK` packets, so scale `tcp_syn_cnt`, `tcp_ack_cnt`, `tcp_psh_cnt`, `tcp_fin_cnt`, `tcp_rst_cnt` proportionally from the donor (`tcp_ack_cnt ≈ total_pkts - 1` on established TCP) — **NEVER** compute `ack = pkts - 1 - fin - psh` AND **NEVER** hardcode `tcp_psh_cnt = pkts - 2` (real TCP sets `PSH` on only ~20–45% of segments, so ALWAYS scale `tcp_psh_cnt` from `donor.tcp_psh_cnt / donor.total_pkts`!). Keep `tcp_urg_cnt = 0` when benign has zero URG packets, and all 6 TCP flags `0` for `UDP`/`ICMP`.
  - **Exact Ethernet Frame Lengths (`pkt_len_min` / `pkt_len_max`):** Copy exact donor `pkt_len_min`, `pkt_len_max`, `pkt_len_std` (and `pkt_len_mean`, unless a noisy DNS tunnel elevates `pkt_len_mean` within `<= 512 B`). **NEVER** multiply `pkt_len_min` or `pkt_len_max` by random jitter like `U(0.9, 1.1)` — on real 802.1Q Ethernet, control frames (`70 B`) and full-MSS segments (`1518 B` MTU) have exact protocol sizes, so jittering them creates impossible >`1518 B` frames and leaks `RF AUC = 1.0`!
  - **Stealth Overlap Discipline:** For every technique's `stealth` tier (except `T1046` which stays probe-sized `1–10 pkts`), anchor `total_pkts`, `duration_sec`, `bwd_pkts`, `pkt_len_*`, `iat_*` shape ratios, and TCP flags closely around the matched benign `train` donor (`±15–25%` perturbation) so `stealth_vs_benign_auc` stays realistically below `0.97`!
- **Exact IAT–Duration Physics & NIC Wire-Speed Cap (assert on synthetic attack rows `att` ONLY!):**
  - Run strict floating-point derived-rate & IAT assertions (`bytes_per_sec`, `pkts_per_sec`, `iat_mean_ms`) on **synthetic attack rows (`att`) ONLY** — raw PCAP-extracted benign rows have sub-millisecond rounding and MUST NOT be altered; verify benign preservation separately via `b.equals(r)`!
  - On `att`: assert `src_ip != dst_ip`, exact `vlan_id` per `src_ip`, `total_pkts == fwd_pkts + bwd_pkts`, `total_bytes == fwd_bytes + bwd_bytes`, `bwd_pkts == 0` iff `bwd_bytes == 0`, `bytes_per_sec == total_bytes / max(duration_sec, 1e-6)`, `pkts_per_sec == total_pkts / max(duration_sec, 1e-6)`.
  - For `total_pkts <= 1`: `iat_min_ms = iat_mean_ms = iat_max_ms = iat_std_ms = 0.0`.
  - For `total_pkts >= 2`: ALWAYS recompute `iat_mean_ms = (duration_sec * 1000.0) / (total_pkts - 1)` and scale donor ratios **directly without artificial floors or caps**: `r_min = donor.iat_min_ms / donor.iat_mean_ms`, `r_max = donor.iat_max_ms / donor.iat_mean_ms`, `r_std = donor.iat_std_ms / donor.iat_mean_ms` (NEVER floor `r_min` at `0.001`/`0.01` — real TCP micro-bursts have `r_min ~ 1e-5–1e-4` — and NEVER cap `r_max` at `3.0`, because real bursty flows have `r_max` up to `total_pkts - 1`!). Compute `iat_min = min(iat_mean * r_min * U(0.85, 1.15), iat_mean)`, `iat_max = max(iat_mean, min(iat_mean * r_max * U(0.85, 1.15), dur * 1000.0))`, `iat_std = max(0.0, iat_mean * r_std * U(0.85, 1.15))`, and strictly enforce `0 <= iat_min_ms <= iat_mean_ms <= iat_max_ms <= duration_sec * 1000.0`.
  - For multi-packet attack rows (`total_pkts >= 5`): assert `pkts_per_sec <= 200_000` and `bytes_per_sec <= 1.25e9` (no physically impossible >10 Gbps bursts!).
  - **Build donor pools strictly from `train_df` (`df.iloc[:i_tr]`), never full `df`**, and keep invariant checks vectorized (fast) rather than slow `iterrows()` / `iloc` loops.

### Phase 4: Reproducible Seeded Generator & Standard Schema
Write a deterministic (`np.random.default_rng(seed)`) Python generator outputting `.parquet` and `.csv`, preserving all benign rows 100% unmodified (`assert b.equals(r)`) and appending:
- `label` (`benign`/`attack`), `mitre_tactic_id`, `mitre_tactic_name`, `mitre_technique_id`, `mitre_technique_name`, `campaign_id`, `attack_tree_node_id`, `attack_tree_branch`, `difficulty_tier` (`benign`/`noisy`/`stealth`), `is_synthetic` (`bool`: `False`/`True`), `split` (`train`/`val`/`test`) — all benign metadata filled with `"NONE"`/`"benign"`/`False` so `0` nulls.

### Phase 5: Mandatory 3-Layer Quality Gate (Must Pass BOTH Tools!)
Run BOTH MCP tools on the generated `.parquet` file:
1. **`dataset_validate_labels`** (`reference_benign_path` set to original benign parquet): must return `status == "PASS"`, `0` errors, `0` nulls, `benign_rows_preserved == True`, 100% valid ATT&CK v20.1 IDs.
2. **`dataset_audit_leakage`** (`attack_tree_path` set to `output/attack_tree.json`): checks single-feature AUC `< 0.97`, categorical/service-pair leakage, self-traffic, VLAN parity, IAT–duration physics, NIC wire-speed limits, internal RFC1918 disjoint footholds, Attack Tree 1:1 coverage & hierarchy, kill-chain ordering, per-technique NIDS semantics (T1046 probe size, periodic C2 beacon CV <= 0.35, T1041 C2 endpoint & volume, T1090 proxy port, T1021 SMB/RDP/SSH, T1498 flood rate), and realistic behavioral RF metrics (`0.65 <= test_roc_auc < 0.995`, ideal `0.80–0.97`, `stealth_vs_benign_auc < 0.995`).
3. **Iterate Until Clean & Report Ground Truth:**
   - If `behavioral_rf_audit.suspiciously_perfect` or `stealth_vs_benign_auc >= 0.995` fires, **diagnose quantitatively in 1 step** by printing `benign` vs `stealth` vs `noisy` quantiles (`min/p50/p95/max`) per protocol on the top-5 RF features before editing.
   - If any `domain_violations` fire, fix each reported technique/tree/beacon/flood issue cleanly, re-run, and re-audit until BOTH tools return **`status == "PASS"`**. Summarize the actual final parquet counts, Attack Tree coverage, per-technique medians, and audit scores concisely in Turkish.
