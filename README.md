# Local AI Stack: llama.cpp (CUDA) + Claude Desktop Gateway + MITRE ATT&CK IDS Dataset Kit

Windows 11 + NVIDIA CUDA (RTX 5070 12 GB VRAM / Blackwell `sm_120` referansıyla optimize edilmiş) üzerinde **yerel açık kaynaklı LLM'leri (`Qwen4-35B-A3B`, `Qwen3.5-35B-A3B`, `Qwen3.5-9B`) 128K context ile yüksek hızda (`74–85 tok/s`)** çalıştırmak, **Claude Desktop (Code `</>` sekmesi)** ile sorunsuz bağlamak ve **MITRE ATT&CK tabanlı savunma amaçlı IDS veriseti üretimi/denetimi** yapmak için hazır kurulum deposudur.

> **Not:** Bu repoda büyük GGUF model dosyaları, derlenmiş `llama.cpp` binary'leri veya kişisel veriler yer almaz. Aşağıdaki doğrudan Hugging Face bağlantıları ve `scripts/download-models.ps1` ile modelleri `C:\models` (NVMe SSD) altına tek komutla indirebilirsiniz.

---

## İçindekiler

- **`scripts/`**:
  - `setup.ps1` — En güncel `llama.cpp` Windows CUDA binary'lerini, MITRE ATT&CK STIX 2.1 indeksini, Python ML kütüphanelerini, MCP sunucularını ve Claude skill/komutlarını otomatik kurar.
  - `download-models.ps1` — Resume destekli (`curl.exe -L -C -`) ve bayt doğrulamalı GGUF model indirici.
  - `start-qwen4-35b.ps1`, `start-qwen35-35b.ps1`, `start-qwen35-9b.ps1` — `131072` (128K) context, `--moe-cache-fit`, `-b 2048 -ub 2048`, `--metrics`, `GGML_CUDA_PDL=0` ve yamalı Jinja şablonlarıyla optimize başlatma scriptleri.
  - `Model-Sec.bat`, `Start-*.bat`, `Monitor-Canli.bat` — Çift tıklanabilir tek tık başlatıcılar ve canlı context/hız/VRAM monitörü (`monitor.ps1`).
  - `statusline.mjs` — Claude Code alt barında aktif model, context doluluk çubuğu ve canlı `tok/s` göstergesi.
- **`templates/`**:
  - `qwen4-claude.jinja`, `qwen35-claude.jinja` — Claude Desktop'ın `ToolSearch` (`tool_reference` içerik bloğu) ve `reasoning_effort` (`medium`) çağrılarında `HTTP 500` hatasını engelleyen yamalı Jinja şablonları.
- **`mcp/`**:
  - `local-web-mcp.mjs` — Sıfır bağımlılıklı yerel MCP (`web_search`, `web_fetch`, `llama_status`).
  - `mitre-ids-mcp.mjs` + `ids_dataset_helper.py` — Resmi yerel MITRE ATT&CK v20.1 STIX 2.1 bilgi tabanı (`mitre_list_tactics`, `mitre_search_techniques`, `mitre_get_technique`), ham PCAP→akış çıkarıcı (`pcap_inspect`, `pcap_to_flows`), IDS veriseti inceleme (`dataset_inspect`), şema/etiket doğrulama (`dataset_validate_labels`) ve 3 katmanlı shortcut/leakage, Attack Tree 1:1 kapsama, teknik-bazlı NIDS semantiği ve `noisy`/`stealth` ayrışma denetçisi (`dataset_audit_leakage`).
- **`claude/`**:
  - `CLAUDE.md`, `settings.json`
  - `skills/`:
    - `ids-mitre-dataset/` (`SKILL.md` + `references/expert_reasoning_playbook.md` + `references/gold_generator_patterns.py`) — 5 aşamalı, 3 protokollü (`TCP/UDP/ICMP`) kurumsal servis→MITRE keşif matrisi, hiyerarşik Attack Tree, `~%10–12` saldırı oranı bütçesi, gerçek `noisy`/`stealth` ayrımı ve tel-seviyesi fizik kuralları.
    - `code-review`, `debug-fix`, `skill-creator`.
  - `commands/`: `/ids-etiketle`, `/durum`, `/review`, `/ozet`.
- **`training/`**:
  - `mitre_ids_reasoning_sft.jsonl` — 3 doğrulanmış kurumsal topolojiden (`family-01`, `family-02`, `family-05`) ve hata ayıklama `<think>...</think>` akıl yürütme zincirlerinden derlenen Unsloth/TRL/Axolotl uyumlu ChatML SFT korpusu.
  - `export_sft_corpus.py` + `README.md` — Bağlam-içi öğretim (In-Context Teaching) ve isteğe bağlı 4-bit QLoRA eğitimi rehberi/üreteci.

---

## Model İndirme Linkleri (Hugging Face)

Modeller repoya dahil değildir. `scripts/download-models.ps1` scriptini çalıştırabilir veya aşağıdaki doğrudan bağlantılardan `C:\models\` altına indirebilirsiniz:

| Model | Quant | Boyut | 128K Hız *(RTX 5070 12GB + 32GB DDR5)* | İndirme Linki |
| :--- | :---: | :---: | :---: | :--- |
| **Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive** | `IQ3_M` | `35.31 GiB` | `~82 tok/s` *(MoE GPU cache + NVMe Engram)* | [Hugging Face Repo](https://huggingface.co/HauhauCS/Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive) · [Doğrudan GGUF](https://huggingface.co/HauhauCS/Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive/resolve/main/Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive-IQ3_M.gguf) |
| **Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive** | `IQ4_XS` | `17.37 GiB` | `~74 tok/s` *(MoE GPU+RAM hibrit)* | [Hugging Face Repo](https://huggingface.co/HauhauCS/Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive) · [Doğrudan GGUF](https://huggingface.co/HauhauCS/Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive/resolve/main/Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive-IQ4_XS.gguf) |
| **Qwen3.5-9B-Uncensored-HauhauCS-Aggressive** | `Q6_K` | `6.85 GiB` | `~85 tok/s` *(Tamamen VRAM)* | [Hugging Face Repo](https://huggingface.co/HauhauCS/Qwen3.5-9B-Uncensored-HauhauCS-Aggressive) · [Doğrudan GGUF](https://huggingface.co/HauhauCS/Qwen3.5-9B-Uncensored-HauhauCS-Aggressive/resolve/main/Qwen3.5-9B-Uncensored-HauhauCS-Aggressive-Q6_K.gguf) |

**Diğer Temel Kaynaklar:**
- `llama.cpp` Windows CUDA Releases: [github.com/ggml-org/llama.cpp/releases](https://github.com/ggml-org/llama.cpp/releases) *(en az `b13435+` önerilir)*
- Resmi MITRE ATT&CK Enterprise STIX 2.1: [github.com/mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data)

---

## Hızlı Kurulum (Windows 11)

### 1. Ön Gereksinimler
```powershell
winget install --id Git.Git -e
winget install --id OpenJS.NodeJS.LTS -e
winget install --id Python.Python.3.12 -e
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### 2. Otomatik Kurulum ve Model İndirme
```powershell
git clone https://github.com/babaTr05/local-ai.git
cd local-ai
.\scripts\setup.ps1
.\scripts\download-models.ps1
```

### 3. Sunucuyu Başlatma
`C:\llama-cpp\scripts\Model-Sec.bat` dosyasına çift tıklayın (veya doğrudan `Start-Qwen4-35B.bat` çalıştırın). Sunucu **`http://127.0.0.1:8080`** üzerinde OpenAI + Anthropic (`/v1/messages`) API ve yerleşik Web UI açar.

---

## Claude Desktop (Code `</>` Sekmesi) Gateway Ayarı

1. Claude Desktop'ta sol üst **`≡` → Help → Troubleshooting → Enable Developer Mode**.
2. Yeniden açılınca **`≡` → Developer → Configure Third-Party Inference**:
   - **Connection:** `Gateway`
   - **Credential kind:** `Static API key` → **Gateway API key:** `local`
   - **Gateway base URL:** `http://127.0.0.1:8080`
   - **Server-side Auto mode checks:** `OFF`
   - **Model discovery:** `OFF`
   - **Model list → `+ Add model`:**
     - **Model ID:** `claude-sonnet-5`
     - **Display name:** `Local Qwen`
     - **Tier alias:** `sonnet`
     - **Claude model behind this ID:** `claude-sonnet-5`
     - **Max effort:** `medium`
3. **Apply Changes** tıklayıp Claude Desktop'ı yeniden başlatın.

## Kullanım Örnekleri (Claude Desktop Code Sekmesi)
- `/durum` — Aktif model, 128K context/KV cache doluluğu, canlı `tok/s` ve GPU VRAM durumu.
- `/ids-etiketle C:\yol\benign_verisetin.parquet` *(veya `.pcap` klasörü)* — Benign IDS verisetini inceleyip resmi MITRE ATT&CK v20.1 teknikleriyle hiyerarşik Attack Tree ve sızıntısız etiketli eğitim veriseti üretme, ardından `dataset_validate_labels` + `dataset_audit_leakage` ile çift `PASS` doğrulama.
- `/review` / `/ozet` — Hızlı kod inceleme ve özetleme.

---

## Doğrulanmış MITRE ATT&CK NIDS Benchmark Özeti (`Qwen4-35B-A3B`)

Kurumsal `family-02` (9.454 benign akış, 6 VLAN, AD + VoIP + DB + Web/DNS + ICMP) üzerinde **Bağlam-İçi Uzman Kılavuz Öğretimi** öncesi vs sonrası karşılaştırma:

| Metrik | Qwen4-35B (Önce) | **Qwen4-35B (Kılavuz Sonrası)** |
| :--- | :---: | :---: |
| **Sertleştirilmiş Audit / Validate** | `REVIEW_REQUIRED` (2 bulgu) | **`PASS` / `PASS` (0 ihlal)** |
| **Protokol & MITRE Tekniği** | `TCP, UDP` · 9 teknik | **`ICMP, TCP, UDP` · 11 teknik** |
| **Saldırı Oranı (`tr / va / te`)** | %3.78 / %3.73 / %3.07 | **%11.50 / %9.74 / %8.27** |
| **Noisy vs Stealth Ayrımı (LogReg / RF)** | `0.902 / 0.898` · `0.987 / 0.990` *(ters)* | **`0.900 / 0.843` · `0.994 / 0.976`** |
| **Zero-Shot Çapraz Transfer (RF / HistGB)** | `0.8969 / 0.8754` | **`0.9127 / 0.9169`** |
