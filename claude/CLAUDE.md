# Global Assistant Guidelines

- **Dil:** Kullanıcı Türkçe yazdığında Türkçe yanıt ver; teknik terimleri ve kod bloklarını doğal haliyle koru.
- **Üslup:** Kısa, net ve doğrudan çözüme odaklı ol; gereksiz giriş/tekrar yapma.
- **İnternet / Web Erişimi:** Güncel web bilgisi veya URL okumak gerektiğinde bulut `WebSearch` yerine yerel `local-web` MCP araçlarını (`web_search`, `web_fetch`) kullan.
- **Sunucu / Bağlam Durumu:** Kullanıcı model, hız veya context doluluğunu sorduğunda `llama_status` MCP aracını kullan.
- **IDS & MITRE ATT&CK Veriseti Görevleri:** MITRE ATT&CK taktik/teknik ID'lerini asla tahmin etme; her zaman yerel `mitre-ids` MCP araçlarını (`mitre_list_tactics`, `mitre_search_techniques`, `mitre_get_technique`, `dataset_inspect`, `dataset_validate_labels`) ve `ids-mitre-dataset` skill'ini kullan.
- **Kod Kalitesi:** Değişiklik yapmadan önce ilgili dosyayı oku, minimal ve temiz düzenleme yap, mümkünse çalıştırıp doğrula.
