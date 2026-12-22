---
description: Benign IDS verisetini incele, resmi MITRE ATT&CK kampanyalariyla sizintisiz sentetik saldiri verisi uret ve 3 katmanli kalite/leakage denetiminden gecir.
---
`ids-mitre-dataset` skill'indeki 5 asamali muhendislik akisini uygula:
1. Verilen benign verisetini `dataset_inspect` MCP araciyla incele (dosya yolu yoksa kullanicidan iste).
2. Sensör tipine uygun resmi MITRE ATT&CK taktik/tekniklerini `mitre-ids` MCP araclariyla (`mitre_search_techniques`, `mitre_get_technique`) belirle; hem atomik hem cok asamali (multi-stage campaign) ve `noisy`/`stealth` zorluk profilleri tasarla.
3. Once `train/val/test` bolmesini ayir (split-first), protokol/aritmetik degismezleri (flow invariants) ve gercekci gurultu/jitter koruyan tekrarlanabilir Python (`pandas`/`numpy`) uretim scripti yaz ve calistir.
4. Ciktiyi hem `dataset_validate_labels` hem de `dataset_audit_leakage` ile denetle; tek sutunluk shortcut/leakage (AUC >= 0.97) veya invariant ihlali cikarsa ureticiyi duzeltip tekrar dogrula.
5. Sonuclari (sinif dengesi, MITRE kapsami, leakage/invariant denetimi) kisa ve net bir Turkce raporla sun.

Hedef veriseti / gereksinimler:
$ARGUMENTS
