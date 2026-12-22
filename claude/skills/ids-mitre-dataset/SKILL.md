---
name: ids-mitre-dataset
description: Research-grade workflow to synthesize, label, and audit defensive IDS (Intrusion Detection System) training datasets by augmenting a benign baseline dataset with realistic MITRE ATT&CK mapped attack telemetry, multi-stage campaigns, and stealth variants—while preventing CICIDS2017/UNSW-NB15-style flow invariant violations and data leakage. Use whenever the user asks to generate, inject, label, or audit synthetic attack datasets on top of a benign IDS dataset.
---

# Research-Grade IDS Dataset Synthesis & MITRE ATT&CK Labeling

Build realistic, statistically faithful, MITRE ATT&CK labeled IDS training and evaluation datasets on top of an existing benign baseline—explicitly avoiding the known structural flaws of legacy benchmarks (CICIDS2017, UNSW-NB15, naive GAN/SMOTE oversampling).

## Scope & Defensive Boundaries
- Operate strictly in **offline ML data engineering & telemetry/feature synthesis** (NetFlow/Zeek/Suricata tabular flows, HTTP/WAF logs, Host/Sysmon/EDR structured telemetry).
- Synthesize **behavioral feature distributions, session timelines, and anonymized telemetry records** for IDS training and adversarial robustness testing—never live exploit code, weaponized malware, or active attacks against real hosts.

---

## 5-Phase Engineering Workflow

### Phase 1: Profile Benign Baseline & Enforce Split-First Discipline
1. Always call `dataset_inspect` on the user's benign file (`.csv`, `.parquet`, `.jsonl`, `.json`) first.
2. Identify the sensor domain and feature semantics:
   - **NIDS / Flow Tabular:** duration, fwd/bwd packet & byte counts, byte/pkt rates, packet length min/mean/max/std, IAT min/mean/max/std, TCP flag counts, ports, protocol.
   - **Application / HTTP Log IDS:** method, path depth/entropy, status code distribution, request/response size, requests-per-second, user-agent diversity.
   - **HIDS / Host & Sysmon Telemetry:** event IDs, parent-child process chains, command-line length/entropy, logon types, file/registry touch rates.
3. **Strict Anti-Leakage Split-First Rule:**
   - Partition the real benign dataset into **`train` / `val` / `test`** (chronological split if timestamps exist; otherwise stratified/grouped by host/session) **BEFORE** fitting empirical distributions or synthesizing attack rows.
   - Fit attack-baseline reference statistics for `train` attacks only from benign `train`, and inject independent attack campaigns into `val` and `test` (never synthesize globally and split afterward).
4. **Metadata Sanitization:**
   - Never assign hardcoded "attacker-only" IP ranges, static ephemeral ports, or out-of-range timestamps to synthetic attacks. Draw host/IP/time metadata from the **same distributions and overlapping time windows** as the benign baseline.

### Phase 2: Grounded MITRE ATT&CK Campaign Design (Avoid the "Checklist" Fallacy)
1. Use the local `mitre-ids` MCP server (`mitre_list_tactics`, `mitre_search_techniques`, `mitre_get_technique` — backed by official local STIX `v20.1` data) to choose techniques whose **Data Components** match what the benign dataset's columns can actually observe.
   - **Never invent or guess `TAxxxx` / `Txxxx` IDs.** Verify every single ID via `mitre_get_technique`.
2. **Avoid isolated atomic-only signatures:** Design **both** standalone attack scenarios **and** chronological **multi-stage kill-chain campaigns** linked by a `campaign_id` (for example: Discovery → Credential Access → Lateral Movement → C2/Exfiltration), with realistic inter-stage dwell times woven into benign background traffic.
3. **Include Difficulty Tiers (`noisy` vs `stealth` / `low-and-slow`):**
   - Generate at least two behavioral intensity tiers per technique (`noisy` textbook bursts AND `stealth` / low-and-slow / mimicry variants whose feature tails overlap partially with benign traffic) so the IDS learns true decision boundaries rather than trivial hard thresholds.

### Phase 3: Protocol & Arithmetic Invariant Enforcement
Tabular generators frequently fail by producing mathematically impossible rows. Your Python synthesis pipeline MUST enforce hard physical/protocol invariants deterministically after sampling:
- **Arithmetic Consistency:**
  - `total_pkts = fwd_pkts + bwd_pkts`, `total_bytes = fwd_bytes + bwd_bytes`
  - `bytes_per_sec = total_bytes / max(duration_sec, eps)` and `pkts_per_sec = total_pkts / max(duration_sec, eps)`
  - `pkt_len_min <= pkt_len_mean <= pkt_len_max` (and same ordering for IAT `min <= mean <= max`)
  - If `bwd_pkts == 0`, then `bwd_bytes == 0` and backward length/IAT stats must be `0`.
- **Protocol State Machine Rules (for TCP/UDP/ICMP flows):**
  - TCP flag counts (SYN, ACK, FIN, RST, PSH, URG) cannot exceed total packet counts and must be `0` for UDP/ICMP flows.
  - Non-negative bounds on durations, counts, lengths, and rates; zero `NaN`/`Inf` in derived ratios.
- **Natural Noise & Jitter:**
  - Never emit constant magic numbers (e.g., identical `536`-byte payloads or exact `1.000s` IATs) — add realistic log-normal / gamma jitter calibrated to the benign baseline's variance.

### Phase 4: Reproducible Python Synthesis Pipeline & Standard Schema
Write a clean, modular, deterministic (`np.random.default_rng(seed)`) Python generator script (using `pandas`, `numpy`, `pyarrow`) that:
1. Preserves **every** original benign feature column with identical names and dtypes.
2. Appends standardized label & provenance columns:
   - `label`: `benign` or `attack`
   - `mitre_tactic_id`: official `TAxxxx` (`NONE` for benign)
   - `mitre_tactic_name`: official tactic name (`NONE` for benign)
   - `mitre_technique_id`: official `Txxxx` or `Txxxx.xxx` (`NONE` for benign)
   - `mitre_technique_name`: official technique name (`NONE` for benign)
   - `campaign_id`: campaign/session group ID (`NONE` for benign)
   - `difficulty_tier`: `benign`, `noisy`, or `stealth`
   - `is_synthetic`: `false` for original benign rows, `true` for synthetic rows
   - `split`: `train`, `val`, or `test`
3. Maintains realistic class proportions (avoid extreme 50/50 unrealistic ratios in `test`; keep `test` closer to realistic low base-rate prevalence, or provide balanced `train` + realistic `test`).

### Phase 5: Mandatory 3-Layer Quality Gate
Before finalizing any generated dataset, run BOTH validation MCP tools and fix every error/leakage flag:
1. **`dataset_validate_labels`** (with `reference_benign_path` set to the original benign dataset):
   - Verifies `status == "PASS"`, 100% valid official MITRE ATT&CK v20.1 tactic/technique IDs, zero missing benign columns, clean `NaN`/`Inf` counts, and class distribution.
2. **`dataset_audit_leakage`**:
   - Computes single-feature ROC-AUC shortcut scores across all columns (flags any individual column with AUC ≥ 0.97 that allows trivial shortcut cheating!).
   - Checks invariant violations (negative durations/counts/bytes, `min > max` ordering bugs, zero-variance attack artifacts, and train/test duplicate row leakage).
3. **Iterate if Leaky:** If `dataset_audit_leakage` flags a trivial single-feature shortcut (e.g., timestamp, port, or overly extreme synthetic feature shift), adjust the generator's feature overlap/jitter and re-run until the audit is clean. Report final metrics, technique breakdown, and audit summary concisely in Turkish.
