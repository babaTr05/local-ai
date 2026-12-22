# Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive (IQ4_XS) — GPU + RAM MoE hibrit
$env:GGML_CUDA_PDL = "0"
Get-Process -Name "llama-server" -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500

& "C:\llama-cpp\llama-server.exe" `
    -m "C:\models\Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive-IQ4_XS.gguf" `
    -ngl 99 -cmoe --moe-cache-fit -t 6 -fa on -ctk q8_0 -ctv q8_0 -c 131072 -b 2048 -ub 2048 --jinja `
    --chat-template-file "C:\llama-cpp\templates\qwen35-claude.jinja" `
    --temp 0.6 --top-p 0.95 --top-k 20 --presence-penalty 0.0 `
    --host 127.0.0.1 --port 8080 --metrics
