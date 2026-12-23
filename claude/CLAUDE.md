# Global Assistant Guidelines

- **Dil:** Kullanıcı Türkçe yazdığında Türkçe yanıt ver; teknik terimleri ve kod bloklarını doğal haliyle koru.
- **Üslup:** Kısa, net ve doğrudan çözüme odaklı ol; gereksiz giriş/tekrar yapma.
- **Deferred MCP Tool Loading (`ToolSearch`) — KRİTİK:**
  - `mcp__cyber-range-lab__*`, `mcp__mitre-ids__*` ve `mcp__local-web__*` araçları deferred (gizli şema) olarak gelir.
  - Bu araçları çağırmadan önce **mutlaka ilk adımda `ToolSearch`** çağır ve `query` olarak `select:` sözdizimini kullan. Örnek:
    `ToolSearch(query="select:mcp__cyber-range-lab__llama_health,mcp__cyber-range-lab__lab_status,mcp__mitre-ids__mitre_get_technique,mcp__local-web__llama_status")`
  - MCP araçları için **ASLA** `mcp__cowork__present_files`, `mcp__cowork__verify_artifact` veya alt ajan (`Agent`) çağırma.
- **İnternet / Web Erişimi:** Güncel web bilgisi veya URL okumak gerektiğinde bulut `WebSearch` yerine yerel `local-web` MCP araçlarını (`web_search`, `web_fetch`) kullan.
- **Sunucu / Bağlam Durumu:** Kullanıcı model, hız veya context doluluğunu sorduğunda `llama_status` MCP aracını kullan.
- **IDS & MITRE ATT&CK Veriseti Görevleri:** MITRE ATT&CK taktik/teknik ID'lerini asla tahmin etme; her zaman yerel `mitre-ids` MCP araçlarını (`mitre_list_tactics`, `mitre_search_techniques`, `mitre_get_technique`, `dataset_inspect`, `dataset_validate_labels`, `dataset_audit_leakage`) ve `ids-mitre-dataset` skill'ini kullan.
- **Kod Kalitesi:** Değişiklik yapmadan önce ilgili dosyayı oku, minimal ve temiz düzenleme yap, mümkünse çalıştırıp doğrula.
