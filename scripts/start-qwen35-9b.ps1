# Qwen3.5-9B-Uncensored-HauhauCS-Aggressive (Q6_K) — Tamamen VRAM'de
$env:GGML_CUDA_PDL = "0"
Get-Process -Name "llama-server" -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500

& "C:\llama-cpp\llama-server.exe" `
    -m "C:\models\Qwen3.5-9B-Uncensored-HauhauCS-Aggressive-Q6_K.gguf" `
    -ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 131072 --jinja `
    --chat-template-file "C:\llama-cpp\templates\qwen35-claude.jinja" `
    --temp 0.6 --top-p 0.95 --top-k 20 --presence-penalty 0.0 `
    --host 127.0.0.1 --port 8080 --metrics
