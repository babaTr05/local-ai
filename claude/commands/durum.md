---
description: Yerel llama-server modelini, context doluluğunu, tok/s hızını ve RTX 5070 VRAM kullanımını göster.
---
`llama_status` MCP aracını (yoksa PowerShell üzerinden `http://127.0.0.1:8080/metrics` ve `nvidia-smi`) kullanarak yerel LLM sunucusunun anlık durumunu (aktif model, KV cache/context doluluğu, prompt/eval hızı, GPU VRAM) kısa bir tablo halinde raporla.
