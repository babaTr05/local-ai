---
name: ids-mitre-dataset
description: Research-grade workflow to inspect PCAP/tabular benign IDS baselines, design hierarchical MITRE ATT&CK v20.1 Attack Trees grounded in train-observed topology across TCP/UDP/ICMP, synthesize wire-faithful per-technique attack flows (with disjoint internal footholds, realistic ~10-12% prevalence, true noisy-vs-stealth separation, periodic C2 beacons, and physically realistic NIC rates), and pass 3-layer schema, leakage, Attack Tree coverage, and per-technique behavioral ML audits using mitre-ids MCP tools. Trigger on /ids-etiketle or any IDS dataset labeling/augmentation task.
---

# Research-Grade IDS Dataset Synthesis & MITRE ATT&CK Labeling

Build realistic, statistically faithful, MITRE ATT&CK v20.1 labeled IDS training and evaluation datasets on top of an existing benign baseline—explicitly avoiding legacy benchmark flaws (single-attacker-IP bias, external IPs posing as internal footholds, fabricated or orphan service pairs, flat Attack Trees, uniform non-periodic "beacons", physically impossible NIC flood rates, port scans shaped like bulk downloads, IAT-duration physics errors, missing noisy-vs-stealth differentiation, timid `<5%` prevalence, and trivially separable synthetic distributions).

## Reference Knowledge Base (Read When Needed)
- **`references/expert_reasoning_playbook.md`**: Complete Enterprise Service-to-MITRE Discovery Matrix (`TCP`/`UDP`/`ICMP`, AD LDAP/Kerberos, VoIP/DB/WinRM/Proxy), Prevalence & Split Budget Formula, Noisy-vs-Stealth Separation Law, Wire-Physics Checklist, Audit-Failure 1-Step Fix Table, and multi-topology worked examples.
- **`references/gold_generator_patterns.py`**: Verified, reusable Python primitives (`profile_benign_train`, `allocate_disjoint_footholds`, `compute_split_counts`, `periodic_beacon_ts`, `synthesize_technique_params`, `build_wire_faithful_flow`, `verify_attack_invariants`).

## Scope & Defensive Boundaries
- Operate strictly in **offline ML data engineering & telemetry/feature synthesis** (PCAP flow extraction, NetFlow/Zeek/Suricata tabular flows, HTTP/WAF logs, Host/Sysmon structured telemetry).
- Synthesize **behavioral feature distributions, session timelines, and anonymized telemetry records** for IDS training and evaluation—never live exploit code, weaponized malware, or active attacks against real hosts.

---

## 5-Phase Engineering Workflow

### Phase 1: Profile Benign Baseline & Enforce Split-First Discipline
1. Inspect the user's benign input first:
   - If `.pcap` / `.pcapng` file or directory, call `pcap_inspect` then `pcap_to_flows` to extract a clean bidirectional NIDS flow table (`.parquet` / `.csv`).
   - If tabular/log (`.csv`, `.parquet`, `.jsonl`, `.json`), call `dataset_inspect`.
   - **Profiling Efficiency Rule:** Combine chronological `train` split protocol inventory (`TCP`/`UDP`/`ICMP`), `(protocol, dst_ip, dst_port)` availability (`n_train >= 2`), VLAN→host mapping, TCP flag ratios, `bwd_pkts` ratio, packet-length quantiles, and `iat_min_ms` quantiles into **1–2 concise Python profiling calls**.
2. **Strict Anti-Leakage Split-First Rule:**
   - Sort benign rows chronologically by `flow_start_ts` and partition into **`train` (70%) / `val` (15%) / `test` (15%)** **BEFORE** fitting any calibration statistics or selecting Attack Tree targets.
   - Calibrate ALL attack parameters and donor pools **from the benign `train` split ONLY**.
   - **Train-Split Service Gate (CRITICAL):** Check `(protocol, dst_ip, dst_port)` row counts **inside benign `train`** BEFORE finalizing the Attack Tree! NEVER include a service pair in `attack_tree.json` if it has `< 2` donor rows in benign `train` (otherwise that node becomes an orphan!).
3. **Zero Metadata / Topology / Foothold Leakage Rules:**
   - **Internal RFC1918 Footholds Only:** Select compromised victim/attacker footholds strictly from **internal RFC1918 benign `src_ip` hosts** (`10.x`, `172.16-31.x`, `192.168.x`) spanning multiple VLANs—NEVER pick an external IP (`198.18/19.x` or public IP) as a compromised internal workstation!
   - **Disjoint Per-Split Footholds:** Assign **completely disjoint internal foothold `src_ip` sets** to `train`, `val`, and `test` (4–6 hosts per split, `0` overlap across splits) with **zero self-traffic (`src_ip != dst_ip`)** and each `src_ip`'s **exact benign `vlan_id`**.
   - **Service-Pair Topology Fidelity:** All non-discovery techniques MUST target real benign-`train`-observed `(protocol, dst_ip, dst_port)` service pairs. Never swap a dedicated service onto the wrong port (e.g., if benign `train` has a real HTTP proxy on `:3128`/`:8080`/`:8888`/`:1080`, `T1090.001` MUST target that proxy port, not generic `:443`!).
   - **Realistic Prevalence & Statistically Solid Per-Class Budgets (CRITICAL):** Compute deterministic even per-node counts from benign split sizes (`n_tr`, `n_va`, `n_te`), targeting **`train ≈ 10–13%`**, **`val ≈ 9–11%`**, **`test ≈ 7.5–9.5%`** (`train >= val >= test`) — NEVER hardcode timid counts (`< 6%` train attack rate or `3` test rows/class on large baselines!). Target **`total_tr ≈ round(n_tr * 0.13)`**, **`total_va ≈ round(n_va * 0.108)`**, **`total_te ≈ round(n_te * 0.090)`**, with `>= 10` test rows per node when `len(benign) >= 5,000` (`>= 6` when `>= 2,000`, `>= 3` on smaller baselines).

### Phase 2: Hierarchical MITRE ATT&CK v20.1 Attack Tree & Per-Technique NIDS Semantics
1. **Multi-Protocol Enterprise Service Discovery Matrix:** Verify EVERY chosen `Network Traffic Flow` technique ID against official local STIX `v20.1` via `mitre_get_technique` (never guess IDs). Cover **ALL observed protocols (`TCP`, `UDP`, AND `ICMP` when `n_train >= 2` across internal hosts!)** grounded strictly in benign-`train`-observed services:
   - `ICMP` (`dst_port == 0` across `>= 2` internal hosts) → **`T1018`** (Remote System Discovery, Stage 1, `src_port = 0` ALWAYS!)
   - Internal multi-port `TCP` + `UDP` (incl. DBs `:3306`/`:5432`, VoIP `:5060`, SNMP `:161`, AD `:88`/`:389`/`:445`, Web `:443`) → **`T1046`** (Network Service Discovery, Stage 1)
   - Active Directory LDAP (`TCP :389`/`:636`, `n_train >= 5`) → **`T1087.002`** (Domain Account, Stage 2)
   - Active Directory Kerberos KDC (`:88`, `n_train >= 5`) → **`T1558.003`** (Kerberoasting, Stage 3)
   - Real Auth/App services (`:445`, `:443`, `:8443`, `:993`, `:22`, `:3389`, `:5432`, `:3306`, `:389`) → **`T1110.003`** (Password Spraying, Stage 3)
   - Lateral Movement: **`T1021.002`** (`TCP :445`), plus **`T1021.006`** (`:5985` WinRM), **`T1021.001`** (`:3389` RDP), or **`T1021.004`** (`:22` SSH) when observed in benign `train` (Stage 4)
   - Internal Proxy (`:3128`/`:8080`/`:8888`/`:1080`, `n_train >= 3`) → **`T1090.001`** (Stage 4–5; omit cleanly if absent)
   - External Web (`:443`/`:80`) → **`T1071.001`** & DNS (`UDP :53`) → **`T1071.004`** (Stage 5, periodic `±15%` beacons)
   - Dual Exfiltration: **`T1041`** (SAME persistent C2 endpoint as `T1071.001`) + **`T1048.003`** (distinct unencrypted `:80`/`:21`/`:587`/`:631`, Stage 6)
   - Impact: **`T1498.001`** (Direct Network Flood against **internal corporate** high-value targets — e.g., ERP `:443` + internal DNS `UDP :53` — NEVER flood your own external C2!, Stage 6)
2. **True Hierarchical Attack Tree (`output/attack_tree.json` + `output/attack_tree.md`):**
   - Write BOTH `output/attack_tree.json` AND `output/attack_tree.md` together in Phase A (right after `mitre_get_technique`, BEFORE writing the generator script!).
   - Define a root objective (`ROOT`) with multiple causal branches and explicit `AND`/`OR` gates where **post-Stage-1 leaf nodes link to their causal earlier-stage `parent_id`** (`non_root_parent_ratio == 1.0`, NEVER flat under `ROOT`!).
   - Every leaf node MUST specify: `node_id`, `parent_id`, `branch`, `stage_order`, `gate`, verified `mitre_tactic_id`, `mitre_tactic_name`, `mitre_technique_id`, `mitre_technique_name`, `protocol`, `target_service_pairs` (all verified `n_train >= 2`!), and explicit `noisy_profile` + `stealth_profile`.
   - **1:1 Tree ↔ Dataset Coverage Across Every Split:** Assign explicit deterministic per-node split counts (NEVER zero-prone `rng.multinomial`!) so EVERY leaf node appears in `train`, `val`, AND `test`, linked via `attack_tree_node_id` & `attack_tree_branch` (`"NONE"` on benign).
3. **Per-Technique Physical Semantics & Mandatory Noisy-vs-Stealth Differentiation (CRITICAL!):**
   - **Interleave Tiers:** ALWAYS use `tier = "noisy" if (k % 2 == 0) else "stealth"` (NEVER `k < noisy_n`!).
   - **Branch EVERY Technique on `tier` (NO EXCEPTIONS!):**
     - **Universal Donor-Anchored `stealth`** (`T1018`, `T1087.002`, `T1558.003`, `T1110.003`, `T1021.*`, `T1090.*`, `T1071.001`, `T1071.004`, `T1048.003`): set `pkts = max(1, round(donor.total_pkts * U(0.85, 1.20)))` (`>= 12` for `T1021.002`) and `dur = donor.duration_sec * U(0.85, 1.20)` with exact donor wire lengths, SPAN `bwd_pkts`, RFC 9293 TCP flag ratios (`rst = donor.tcp_rst_cnt`), and unclamped donor IAT ratios. This guarantees **`stealth_vs_benign_auc` in `0.78–0.94`** AND **`noisy_vs_benign_auc > stealth_vs_benign_auc`**!
     - **`T1018` (Remote System Discovery, ICMP):** `src_port = 0`, `dst_port = 0`, all TCP flags `0`; `noisy`: `5–12` echo probes (`0.05–1.2s`); `stealth`: donor-anchored `±20%`.
     - **`T1046` (Network Service Discovery):** Probe **`>= 4` distinct internal TCP + UDP endpoints** (e.g., AD, SMB, DB, Web, VoIP); `noisy`: `3–8 pkts`, `0.001–0.25s`, 45% TCP `rst=1`; `stealth`: `2–5 pkts`, `min(donor.dur, 0.35s)`, `rst=0` (median `<= 10 pkts`, `< 0.8s`).
     - **`T1087.002` (AD LDAP) & `T1558.003` (Kerberoasting):** `noisy`: bulk LDAP queries (`22–56 pkts`, `1.4–3.2×` dur) / burst TGS-REQ (`14–35 pkts`, `1.3–3.5×` dur); `stealth`: donor-anchored `±20%`.
     - **`T1110.003` (Password Spraying):** Target real auth/app TCP services (`:445`, `:443`, `:993`, `:389`, `:88`, `:8443`, `:5432`, `:22`, `:3389` — never `:53`/`:123`); `noisy`: `14–36 pkts`, 30% TCP `rst=1`; `stealth`: donor-anchored `±20%`.
     - **`T1021.002` (SMB `:445`) / `T1021.006` (WinRM `:5985`) / `T1021.001` (`:3389`) / `T1021.004` (`:22`):** Exact port only; `noisy`: substantive sessions (`55–145 pkts` SMB, `35–110 pkts` WinRM/RDP/SSH, `median bytes > T1046`); `stealth`: donor-anchored `±20%` (`>= 12 pkts` for SMB).
     - **`T1090.001` (Internal Proxy):** Real proxy port (`:3128`/`:8080`/`:8888`/`:1080`) ONLY; `noisy`: `24–80 pkts`; `stealth`: donor-anchored `±20%`.
     - **`T1071.001` (Web C2) & `T1071.004` (DNS C2):**
       - Target real external non-RFC1918 web (`:443`/`:80`) & external DNS (`:53`) whenever present in benign `train`.
       - Schedule ALL `K` beacons (both tiers combined!) on ONE periodic `±15%` jitter grid inside `(split, campaign_id)` stage window `[s0, s1]`: `interval = (s1 - s0) / (K + 1); ts = clip(s0 + (k + 1) * interval + U(-0.15, 0.15) * interval, s0 + 0.001, s1 - 0.001)` (`CV ≈ 0.08–0.18 <= 0.35`).
       - `T1071.001` `noisy`: `18–36 pkts`; `stealth`: donor-anchored `±20%`.
       - `T1071.004` `noisy`: elevated encoded DNS bursts (`3–11 pkts`, `0.003–0.35s`, `pkt_len_mean` `210–380 B`); `stealth`: donor-anchored `±20%`.
     - **`T1041` (Exfiltration Over C2 Channel):** EXACT SAME persistent `(dst_ip, dst_port)` as `T1071.001`, Stage 6; `noisy`: `4.0–10.0×` C2 beacon median `fwd_bytes` (`85–220 pkts`, `0.8–6.0s`); `stealth`: `2.0–3.8×` C2 median (`32–70 pkts`, `max(0.25, donor.dur * U(1.2, 2.8))`).
     - **`T1048.003` (Exfil Over Unencrypted Non-C2):** Distinct unencrypted service (`:80`, `:21`, `:587`, `:631` — NEVER `T1041`'s endpoint!); `noisy`: `70–200 pkts` (`0.3–6.0s`); `stealth`: donor-anchored `±20%`.
     - **`T1498.001` (Direct Network Flood):** Target real **internal corporate** services (prefer TCP + UDP mix, e.g. ERP `:443` + internal DNS `:53`); `noisy`: `300–1800 pkts` at `350–4000 pps` over `0.4–5.0s` (`<= 200k pps`, `<= 1.25e9 B/s`); `stealth`: pulse degradation `60–180 pkts` over `1.0–6.0s`.
4. **Chronological Kill-Chain Ordering:** Within each campaign, earlier `stage_order` slices strictly precede later stages (`t0 + (stage - 1)*w .. t0 + stage*w`), all strictly inside that split's benign `[min_ts, max_ts]` window.

### Phase 3: Wire-Level Fidelity & Hard Invariant Enforcement
- **Safe Donor Sampling & Real Wire Physics:**
  - Always index donor pools with `donor = pool.iloc[int(rng.choice(len(pool)))]` strictly from `train_df` (`df.iloc[:i_tr]`). Never force artificial duration floors onto stealth flows.
  - **Strict `bwd_pkts` / `bwd_bytes` Donor Fidelity:** If `donor['bwd_pkts'] == 0`, ALWAYS keep `bwd_pkts = 0` and `bwd_bytes = 0`! Only scale `bwd_pkts > 0` when `donor['bwd_pkts'] > 0`.
  - **Real TCP Flag Overlap (RFC 9293):** Scale `tcp_ack_cnt` and `tcp_psh_cnt` proportionally from `donor.tcp_* / donor.total_pkts` (`syn/fin/rst` anchored to donor, `urg = 0`). NEVER compute `ack = pkts - 1 - fin - psh` and NEVER hardcode `tcp_psh_cnt = pkts - 2`. All 6 TCP flags MUST be `0` for `UDP`/`ICMP`, and `src_port = 0` for `ICMP` (`32768–60999` for TCP/UDP).
  - **Exact Ethernet Frame Lengths (`<= 1518 B`) & MTU-Safe Volume:** Copy exact donor `pkt_len_min`, `pkt_len_max`, `pkt_len_std` (NEVER multiply `pkt_len_min`/`pkt_len_max` by `U(0.9, 1.1)`!). When overriding `fwd_bytes` (e.g., `T1041`), if `(fwd_bytes + bwd_bytes) / tp > 1518.0`, increase `tp = ceil((fwd_bytes + bwd_bytes) / min(1450.0, pl_max))` so MTU `<= 1518 B` is respected. When `tp == 1` and `bwd_pkts == 0`, set `pkt_len_min = pkt_len_max = fwd_bytes`, `pkt_len_mean = float(fwd_bytes)`, `pkt_len_std = 0.0`, `iat_* = 0.0`.
- **Exact IAT–Duration Physics & NIC Wire-Speed Cap (assert on `att` ONLY!):**
  - Run strict floating-point assertions on **synthetic attack rows (`att`) ONLY** — never modify benign rows; verify benign integrity via `all(b_check[c].equals(df[c]) for c in df.columns)`.
  - For `tp >= 2`: compute `iat_mean_ms = (dur * 1000.0) / (tp - 1)` and scale unclamped donor ratios (`r_min = d.iat_min_ms / d.iat_mean_ms`, `r_max = d.iat_max_ms / d.iat_mean_ms`, `r_std = d.iat_std_ms / d.iat_mean_ms`) by `U(0.85, 1.15)` clipped only to `[0, iat_mean]` and `[iat_mean, dur * 1000]`.
  - For `tp >= 5`: assert `pkts_per_sec <= 200_000` and `bytes_per_sec <= 1.25e9`. Keep assertions vectorized (fast).

### Phase 4: Reproducible Seeded Generator & Standard Schema
Write a deterministic (`np.random.default_rng(seed)`) Python generator outputting `.parquet` and `.csv`, preserving all benign rows 100% unmodified and appending:
- `label` (`benign`/`attack`), `mitre_tactic_id`, `mitre_tactic_name`, `mitre_technique_id`, `mitre_technique_name`, `campaign_id`, `attack_tree_node_id`, `attack_tree_branch`, `difficulty_tier` (`benign`/`noisy`/`stealth`), `is_synthetic` (`bool`: `False`/`True`), `split` (`train`/`val`/`test`) — benign metadata filled with `"NONE"`/`"benign"`/`False` so `0` nulls.

### Phase 5: Mandatory 3-Layer Quality Gate (Must Pass BOTH Tools!)
Run BOTH MCP tools on the generated `.parquet` file:
1. **`dataset_validate_labels`** (`reference_benign_path` set to original benign parquet): must return `status == "PASS"`, `0` errors, `0` nulls, `benign_rows_preserved == True`, 100% valid ATT&CK v20.1 IDs.
2. **`dataset_audit_leakage`** (`attack_tree_path` set to `output/attack_tree.json`): checks single-feature AUC `< 0.97`, categorical/service-pair leakage, self-traffic, VLAN parity, IAT–duration physics, NIC wire-speed limits, internal RFC1918 disjoint footholds, realistic attack prevalence (`train >= 6%` on baselines `>= 2,000` rows, `train >= val >= test`), Attack Tree 1:1 coverage & hierarchy, kill-chain ordering, per-technique NIDS semantics, and realistic behavioral RF grading (`test_roc_auc` in `[0.65, 0.994]`, **`stealth_vs_benign_auc < 0.985`**, and **`noisy_vs_benign_auc >= stealth_vs_benign_auc`**).
3. **Iterate Until Clean & Report Ground Truth:**
   - If `stealth_vs_benign_auc >= 0.985`, `stealth > noisy`, or `suspiciously_perfect` fires, diagnose quantitatively in 1 step by printing benign vs stealth vs noisy quantiles on the top-5 RF features (and checking every technique's `tier == "stealth"` branch), fix cleanly, re-run, and re-audit until BOTH tools return **`status == "PASS"`**.
   - Summarize the actual final parquet counts, Attack Tree coverage, per-technique medians, noisy-vs-stealth audit scores, and multi-class F1 concisely in Turkish.
