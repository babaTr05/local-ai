# Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive (IQ3_M) — Qwen 4 + otomatik MoE GPU önbelleği + NVMe Engram
$env:GGML_CUDA_PDL = "0"
Get-Process -Name "llama-server" -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500

& "C:\llama-cpp\llama-server.exe" `
    -m "C:\models\Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive-IQ3_M.gguf" `
    -ngl 99 -cmoe --moe-cache-fit -t 6 -fa on -ctk q8_0 -ctv q8_0 -c 131072 -b 2048 -ub 2048 --jinja `
    --chat-template-file "C:\llama-cpp\templates\qwen4-claude.jinja" `
    --temp 0.6 --top-p 0.95 --top-k 20 --presence-penalty 0.6 `
    --dry-multiplier 0.8 --dry-base 1.75 --dry-allowed-length 3 --dry-penalty-last-n 1024 `
    --host 127.0.0.1 --port 8080 --metrics
