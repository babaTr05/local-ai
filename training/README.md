# Teaching & Fine-Tuning Local Models for MITRE ATT&CK NIDS Synthesis

This directory documents our **two-tier approach** for transferring expert MITRE ATT&CK v20.1 threat-modeling, Attack Tree construction, and NIDS wire-physics reasoning into local open-weight models.

---

## Tier 1 — Immediate In-Context Teaching (Live Now on `Qwen4-35B-A3B`)

Because `Qwen4-35B-A3B-IQ3_M.gguf` runs at **128K context (`75–83 tok/s`)** on a 12 GB RTX 5070 via `llama.cpp`, the highest-leverage, zero-VRAM way to upgrade the model immediately is structured **In-Context Skill & Playbook Teaching**:

- **`claude/skills/ids-mitre-dataset/SKILL.md`**: Core 5-phase engineering contract.
- **`claude/skills/ids-mitre-dataset/references/expert_reasoning_playbook.md`**: Full Enterprise Service-to-MITRE Discovery Matrix (`TCP`/`UDP`/`ICMP`, Active Directory LDAP/Kerberos, WinRM/RDP/SSH, Squid Proxy, VoIP/DB), Prevalence & Split Budget Formula (`~11.5% / 9.8% / 8.2%`), True Noisy-vs-Stealth Separation Law, Wire-Physics Checklist, Audit-Failure 1-Step Fix Table, and worked multi-topology examples.
- **`claude/skills/ids-mitre-dataset/references/gold_generator_patterns.py`**: Reusable verified Python primitives (`profile_benign_train`, `allocate_disjoint_footholds`, `compute_split_counts`, `periodic_beacon_ts`, `synthesize_technique_params`, `build_wire_faithful_flow`, `verify_attack_invariants`).

Every Claude Code / Claude Desktop / CLI harness session that loads `ids-mitre-dataset` automatically inherits these methods with zero retraining cost.

---

## Tier 2 — True Weight Fine-Tuning (4-Bit QLoRA / SFT Corpus)

### Hardware Reality Check (RTX 5070 12 GB VRAM)
| Model | Can QLoRA-Train Locally on 12 GB VRAM? | Recommended Path |
|---|---|---|
| **`Qwen4-35B-A3B-IQ3_M.gguf`** | **No** (quantized GGUF cannot backprop directly; 35B MoE + 21.8 GB Engram BF16/NF4 requires 48–80 GB VRAM) | Use **Tier 1 In-Context Playbook** locally, OR run QLoRA on a cloud A100/H100 (80 GB) and re-export to GGUF. |
| **`Qwen3.5-9B`** | **Yes!** (~8.5–10 GB VRAM with Unsloth 4-bit QLoRA, `r=16`, `lora_alpha=32`, `bf16=True`, `gradient_checkpointing="unsloth"`, `max_seq_length=8192`) | Export `.jsonl` below, train LoRA adapter locally via Unsloth/TRL, merge & convert to GGUF (`Q6_K`) via `llama.cpp`. |

### Generating the SFT / Reasoning Distillation Dataset (`.jsonl`)
`export_sft_corpus.py` packages verified double-`PASS` topologies, `<think>...</think>` reasoning chains, hierarchical Attack Trees, deterministic generators, and audit-debugging traces into standard ChatML JSONL format (compatible with **Unsloth**, **TRL `SFTTrainer`**, **Axolotl**, and **LLaMA-Factory**):

```powershell
python training/export_sft_corpus.py `
  --out C:\llama-cpp\data\training\mitre_ids_reasoning_sft.jsonl `
  --f02-tree <path-to-family02-attack_tree.json> `
  --f02-gen  <path-to-family02-generator.py>
```

> **Note:** Expand the `.jsonl` with additional verified topologies (target `50–200+` diverse examples before running weight fine-tuning so the LoRA adapter generalizes rather than memorizing 3 subnets).
