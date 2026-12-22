# Resume-capable GGUF downloader for C:\models (NVMe SSD recommended)
# Models are NOT stored in this Git repository — this script fetches them directly from Hugging Face.
$ErrorActionPreference = 'Stop'
$modelsDir = "C:\models"
New-Item -ItemType Directory -Force -Path $modelsDir | Out-Null

$downloads = @(
  @{
    Key = "1"
    Name = "Qwen3.5-9B-Uncensored-HauhauCS-Aggressive-Q6_K.gguf"
    Url = "https://huggingface.co/HauhauCS/Qwen3.5-9B-Uncensored-HauhauCS-Aggressive/resolve/main/Qwen3.5-9B-Uncensored-HauhauCS-Aggressive-Q6_K.gguf"
    ExpectedBytes = 7359259008
    Desc = "Qwen3.5-9B Q6_K (~6.85 GiB, 100% VRAM on 12GB GPU)"
  },
  @{
    Key = "2"
    Name = "Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive-IQ4_XS.gguf"
    Url = "https://huggingface.co/HauhauCS/Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive/resolve/main/Qwen3.5-35B-A3B-Uncensored-HauhauCS-Aggressive-IQ4_XS.gguf"
    ExpectedBytes = 18650134592
    Desc = "Qwen3.5-35B-A3B IQ4_XS (~17.37 GiB, MoE GPU+RAM hybrid)"
  },
  @{
    Key = "3"
    Name = "Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive-IQ3_M.gguf"
    Url = "https://huggingface.co/HauhauCS/Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive/resolve/main/Qwen4-35B-A3B-Uncensored-HauhauCS-Aggressive-IQ3_M.gguf"
    ExpectedBytes = 37913933952
    Desc = "Qwen4-35B-A3B IQ3_M (~35.31 GiB, MoE GPU cache + NVMe Engram)"
  }
)

Write-Host "Available models to download into ${modelsDir}:" -ForegroundColor Cyan
foreach ($d in $downloads) { Write-Host ("  [" + $d.Key + "] " + $d.Desc) }
Write-Host "  [A] All 3 models (~59.5 GiB total)"
$choice = Read-Host "Select (1, 2, 3, or A)"

$selected = if ($choice -match "^[Aa]$") { $downloads } else { $downloads | Where-Object { $_.Key -eq $choice } }
if (-not $selected) { Write-Error "Invalid selection."; exit 1 }

foreach ($d in $selected) {
  $dest = Join-Path $modelsDir $d.Name
  Write-Host ("=== Downloading: " + $d.Name + " ===") -ForegroundColor Yellow
  curl.exe -L -C - --retry 5 --retry-delay 5 --fail -o $dest $d.Url
  if ($LASTEXITCODE -ne 0) { throw ("Download failed for " + $d.Name) }
  $actual = (Get-Item $dest).Length
  if ($actual -ne $d.ExpectedBytes) {
    throw ("Size mismatch for " + $d.Name + ": got " + $actual + ", expected " + $d.ExpectedBytes)
  }
  Write-Host ("Verified OK: " + $d.Name) -ForegroundColor Green
}
