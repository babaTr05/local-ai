---
name: ids-mitre-dataset
description: Research-grade workflow to inspect PCAP/tabular benign IDS baselines, synthesize MITRE ATT&CK v20.1 labeled datasets (with multi-stage campaigns, disjoint footholds, topology-faithful service pairs, and wire-faithful stealth variants), and pass 3-layer schema, categorical/service-pair leakage, IAT-duration physics, flow invariant, and behavioral RandomForest audits using mitre-ids MCP tools. Trigger on /ids-etiketle or any IDS dataset labeling/augmentation task.
---

# Research-Grade IDS Dataset Synthesis & MITRE ATT&CK Labeling

Build realistic, statistically faithful, MITRE ATT&CK v20.1 labeled IDS training and evaluation datasets on top of an existing benign baseline—explicitly avoiding legacy benchmark flaws (CICIDS2017/UNSW-NB15 single-attacker-IP bias, fabricated ports or host-service mismatches, self-traffic loops, IAT-duration physics errors, and trivially separable synthetic distributions).

## Scope & Defensive Boundaries
- Operate strictly in **offline ML data engineering & telemetry/feature synthesis** (PCAP flow extraction, NetFlow/Zeek/Suricata tabular flows, HTTP/WAF logs, Host/Sysmon structured telemetry).
- Synthesize **behavioral feature distributions, session timelines, and anonymized telemetry records** for IDS training and evaluation—never live exploit code, weaponized malware, or active attacks against real hosts.

---

## 5-Phase Engineering Workflow

### Phase 1: Profile Benign Baseline & Enforce Split-First Discipline
1. Always inspect the user's benign input first:
   - If the input is a **`.pcap` / `.pcapng` file or PCAP directory**, call `pcap_inspect` (or `dataset_inspect`) to inspect protocols, VLANs, top hosts/ports, packet length stats, and duration—then call `pcap_to_flows` to extract a clean bidirectional NIDS flow table (`.parquet` / `.csv`) before modeling.
   - If the input is tabular/log (`.csv`, `.parquet`, `.jsonl`, `.json`), call `dataset_inspect`.
   - **Profiling Efficiency Rule:** Combine VLAN/host mapping, `(dst_ip, dst_port)` service pairs per protocol, TCP flag distributions, packet-length quantiles, and IAT ratios into **at most 1–2 comprehensive Python profiling calls** — do NOT loop on repetitive tiny exploratory snippets before writing the generator script.
2. **Strict Anti-Leakage Split-First Rule:**
   - Partition the real benign dataset chronologically into **`train` (70%) / `val` (15%) / `test` (15%)** **BEFORE** fitting any calibration statistics or synthesizing attack rows.
   - Calibrate ALL synthetic attack parameters (IPs, VLANs, `(dst_ip, dst_port)` service maps, packet-length bounds, `bwd_pkts` ratios, micro-burst IAT pools) **from the benign `train` split ONLY**.
3. **Zero Metadata / Topology / Categorical Leakage Rules (CRITICAL):**
   - **NEVER hardcode a single attacker `src_ip`!** Select **multiple disjoint compromised host IPs** from the benign `src_ip` pool (spanning multiple VLANs if benign has multiple VLANs), with **disjoint foothold IPs for `train`, `val`, and `test`** so the IDS cannot memorize attacker IPs.
   - **NEVER generate self-traffic (`src_ip == dst_ip`)** when benign has zero self-loops, and **ALWAYS assign each `src_ip` its exact observed `vlan_id`** from benign `train`.
   - **Enforce `(dst_ip, dst_port)` Service-Pair Topology Fidelity:** Never invent ports absent from benign `train` AND never pair a service port with a host that does not serve it in benign `train`!
     - Extract real `(dst_ip, dst_port)` pairs per protocol from benign `train` (e.g., auth services `(dc-01, 88/389/636/445)` or `(fs-01, 445)`, external HTTPS `(198.18.x.x, 443)` — NEVER send internal-only port `8443` to external hosts that only speak `443`, and NEVER brute-force Kerberos/LDAP against workstations!).
     - Only Discovery (`T1046`) may probe arbitrary benign-observed service ports across internal server IPs; all non-discovery techniques (`T1110`, `T1071.*`, `T1041`, `T1498.*`, etc.) MUST target real benign-observed `(dst_ip, dst_port)` service pairs.
   - Keep `split` attack prevalence realistic: **`train` >= `val` >= `test`** (e.g., `train ~12-15%`, `val ~10-12%`, `test ~8-11%`) — ALWAYS pass each split's planned count into the generator!

### Phase 2: Grounded MITRE ATT&CK v20.1 Multi-Stage Campaign Design
1. Use the local `mitre-ids` MCP server (`mitre_list_tactics`, `mitre_search_techniques`, `mitre_get_technique` — backed by official local STIX `v20.1`) to choose 4–6 techniques whose **Data Components** match the dataset's observable columns (`Network Traffic Flow` for NIDS flows).
   - **Never guess `TAxxxx` / `Txxxx` IDs.** Verify every ID via `mitre_get_technique`.
2. **Enforce True Kill-Chain Continuity:**
   - Link chronological stages inside a campaign (`campaign_id`): e.g. `T1046` (TCP SYN + UDP Discovery against internal servers) → `T1110` (Brute Force targeting real discovered auth `(dst_ip, dst_port)` pairs) → `T1071.001` (**periodic ±15% jitter** HTTPS C2 beacon to a **persistent external `(c2_ip, c2_port)` pair observed in benign**, e.g., `:443`) → `T1041` (Exfiltration to the **SAME persistent `(c2_ip, c2_port)`**), plus parallel `T1498.001` (Direct Network Flood targeting a real internal `(server_ip, service_port)` pair).
3. **Include Two Difficulty Tiers (`noisy` + `stealth`):**
   - `noisy`: clear behavioral anomaly (high rate, burst sweep, sustained exfil).
   - `stealth`: **anchored directly on perturbed real benign `train` flows** (scaling duration/packets/bytes subtly while recomputing EVERY derived rate and IAT invariant from the final `duration_sec` and `total_pkts`) so the IDS learns real behavioral boundaries instead of trivial thresholds.

### Phase 3: Wire-Level Fidelity & Hard Invariant Enforcement
Calibrate synthetic flows to the real capture's wire-level physics:
- **Wire-Level Realism (Prevents `RF AUC = 1.0` Shortcut Leakage):** Match real TCP control frame sizes (`pkt_len_min` ~`70 B` for 802.1Q, not hardcoded `58 B` if benign TCP uses `70 B`), real TCP MSS (`pkt_len_max` = `1518 B` for multi-segment flows), empirical `bwd_pkts > 0` ratio (important on SPAN/VLAN mirrors!), realistic **empirical micro-burst `iat_min_ms`** sampled from benign `train` (e.g. `~0.003 ms`, NEVER artificial `0.5 × iat_mean_ms`!), realistic benign-proportional `tcp_fin_cnt` / `tcp_psh_cnt` / `pkt_len_std`, and `tcp_urg_cnt = 0` if benign has zero URG packets.
- **Hard Arithmetic, IAT Physics & Protocol Invariants (assert before write):**
  - `src_ip != dst_ip` (no synthetic self-loops) and `vlan_id` matches `src_ip`'s benign VLAN
  - `total_pkts == fwd_pkts + bwd_pkts` and `total_bytes == fwd_bytes + bwd_bytes`
  - `bwd_pkts == 0` iff `bwd_bytes == 0`
  - `bytes_per_sec == total_bytes / max(duration_sec, 1e-6)` and `pkts_per_sec == total_pkts / max(duration_sec, 1e-6)`
  - `pkt_len_min <= pkt_len_mean <= pkt_len_max`
  - **Exact IAT–Duration Physics (including stealth!):** When `total_pkts <= 1`, set `iat_min_ms = iat_mean_ms = iat_max_ms = iat_std_ms = 0.0`. When `total_pkts >= 2`, ALWAYS recompute `iat_mean_ms = (duration_sec * 1000.0) / (total_pkts - 1)` from the final `duration_sec` and `total_pkts` (NEVER independently scale `ref_row["iat_mean_ms"]`!), and strictly enforce `0 <= iat_min_ms <= iat_mean_ms <= iat_max_ms <= duration_sec * 1000.0` (a single gap can NEVER exceed flow duration!).
  - `duration_sec >= 0`, `flow_end_ts >= flow_start_ts`, zero `NaN`/`Inf`
  - For non-TCP flows (`UDP`/`ICMP`), all 6 TCP flag counts MUST be `0`; for TCP, every flag count `<= total_pkts`.

### Phase 4: Reproducible Seeded Generator & Standard Schema
Write a deterministic (`np.random.default_rng(seed)`) Python generator script (supporting an env var override for sandbox/host paths) outputting `.parquet` and `.csv`, preserving all original benign columns unmodified and appending:
- `label` (`benign` / `attack`), `mitre_tactic_id`, `mitre_tactic_name`, `mitre_technique_id`, `mitre_technique_name`, `campaign_id`, `difficulty_tier` (`benign`/`noisy`/`stealth`), `is_synthetic` (`false`/`true`), `split` (`train`/`val`/`test`).

### Phase 5: Mandatory 3-Layer Quality Gate (Must Pass Both Tools!)
Run BOTH MCP tools on the generated `.parquet` file:
1. **`dataset_validate_labels`** (with `reference_benign_path` set to the original benign file): must return `status == "PASS"`, **0 errors**, **0 null cells** (fill benign metadata with `"NONE"`/`"benign"`/`False`), **100% unmodified benign baseline rows**, 100% valid ATT&CK v20.1 IDs, and 0 missing benign columns.
2. **`dataset_audit_leakage`**: checks single-feature numeric AUC (`< 0.97`), **categorical IP/port/VLAN leakage**, **non-discovery `(dst_ip, dst_port)` unseen service-pair leakage**, **self-traffic (`src_ip == dst_ip`)**, **VLAN-to-host consistency**, **IAT–duration telescoping-sum and upper-bound physics**, **split prevalence ordering**, **split temporal window containment** (each split's attacks MUST lie strictly inside that split's benign `[min_ts, max_ts]`!), train/test row overlap (`0`), and **behavioral-only RandomForest Test ROC-AUC in a realistic band (`0.65 <= AUC < 0.995`, ideal target `0.80–0.97`)** — never copy benign rows verbatim to force AUC down to `~0.50`!
3. **Iterate Until Clean & Report Ground Truth:** If ANY flag (`shortcut_leakage_flags`, `categorical_leakage_flags`, `invariant_violations`, `behavioral_rf_audit.suspiciously_perfect`, or `behavioral_rf_audit.under_separable`) fires, fix the generator, re-run, and re-audit until BOTH tools return `status == "PASS"`. Summarize the actual observed values printed from the final parquet (exact counts, footholds, actual C2 `(ip, port)`, audit metrics) clearly in Turkish.
