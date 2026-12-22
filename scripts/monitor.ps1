# Canli Context, Hiz ve VRAM Monitoru (her 2 saniyede guncellenir)
$Host.UI.RawUI.WindowTitle = "llama.cpp Canli Monitor (127.0.0.1:8080)"

function Draw-Bar([double]$pct, [int]$width = 28) {
  $p = [math]::Max(0, [math]::Min(100, $pct))
  $filled = [int][math]::Round(($p / 100.0) * $width)
  return "[" + ("#" * $filled) + ("-" * ($width - $filled)) + "]"
}

while ($true) {
  Clear-Host
  Write-Host "============================================================" -ForegroundColor Cyan
  Write-Host "  llama.cpp CANLI MONITOR  |  http://127.0.0.1:8080" -ForegroundColor Cyan
  Write-Host "  Kapatmak icin Ctrl+C" -ForegroundColor DarkGray
  Write-Host "============================================================" -ForegroundColor Cyan
  Write-Host ""

  # 1. Server & Model status
  $healthy = $false
  try {
    $h = Invoke-RestMethod -Uri "http://127.0.0.1:8080/health" -TimeoutSec 2 -ErrorAction Stop
    if ($h.status -eq "ok") { $healthy = $true }
  } catch {}

  if ($healthy) {
    Write-Host "  Sunucu Durumu : " -NoNewline; Write-Host "CALISIYOR (OK)" -ForegroundColor Green
    try {
      $models = Invoke-RestMethod -Uri "http://127.0.0.1:8080/v1/models" -TimeoutSec 2 -ErrorAction Stop
      $mId = if ($models.data -and $models.data.Count -gt 0) { Split-Path $models.data[0].id -Leaf } else { "Bilinmiyor" }
      $nCtx = if ($models.data[0].meta.n_ctx) { [int]$models.data[0].meta.n_ctx } else { 131072 }
      Write-Host ("  Aktif Model   : " + $mId) -ForegroundColor White
    } catch { $nCtx = 131072 }

    # 2. Metrics (KV cache & tok/s)
    try {
      $mText = (Invoke-WebRequest -Uri "http://127.0.0.1:8080/metrics" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop).Content
      $getM = {
        param($name)
        if ($mText -match "(?m)^$name(?:\{[^}]*\})?\s+([0-9\.eE\+\-]+)") { return [double]$Matches[1] }
        return $null
      }
      $kvTok = & $getM "llamacpp:kv_cache_tokens"
      $kvRatio = & $getM "llamacpp:kv_cache_usage_ratio"
      $evalTps = & $getM "llamacpp:predicted_tokens_seconds"
      $promptTps = & $getM "llamacpp:prompt_tokens_seconds"
      $reqsProc = & $getM "llamacpp:requests_processing"

      $pct = if ($null -ne $kvRatio) { [math]::Round($kvRatio * 100, 1) } elseif ($null -ne $kvTok -and $nCtx -gt 0) { [math]::Round(($kvTok / $nCtx) * 100, 1) } else { 0.0 }
      $usedStr = if ($null -ne $kvTok) { [int]$kvTok } else { 0 }

      Write-Host ""
      Write-Host ("  Context / KV  : " + (Draw-Bar $pct) + " " + $pct + "% (" + $usedStr + " / " + $nCtx + " tok)") -ForegroundColor Yellow
      Write-Host ("  Prompt Hizi   : " + $(if ($promptTps) { [math]::Round($promptTps, 2).ToString() + " tok/s" } else { "-" }))
      Write-Host ("  Uretim Hizi   : " + $(if ($evalTps) { [math]::Round($evalTps, 2).ToString() + " tok/s" } else { "-" })) -ForegroundColor Green
      Write-Host ("  Aktif Istek   : " + $(if ($null -ne $reqsProc) { [int]$reqsProc } else { 0 }))
    } catch {
      Write-Host "  Metrikler     : (--metrics okunamadi)" -ForegroundColor DarkYellow
    }
  } else {
    Write-Host "  Sunucu Durumu : " -NoNewline; Write-Host "KAPALI (Model baslatilmadi)" -ForegroundColor Red
  }

  # 3. GPU VRAM & RAM
  Write-Host ""
  try {
    $gpu = (nvidia-smi --query-gpu=memory.used,memory.total,utilization.gpu,temperature.gpu --format=csv,noheader,nounits).Trim() -split ","
    $vUsed = [double]$gpu[0].Trim()
    $vTot  = [double]$gpu[1].Trim()
    $vUtil = [int]$gpu[2].Trim()
    $vTemp = [int]$gpu[3].Trim()
    $vPct  = [math]::Round(($vUsed / $vTot) * 100, 1)
    Write-Host ("  RTX 5070 VRAM : " + (Draw-Bar $vPct) + " " + $vPct + "% (" + [int]$vUsed + " / " + [int]$vTot + " MiB)") -ForegroundColor Magenta
    Write-Host ("  GPU Yuk / Isi : " + $vUtil + "%  |  " + $vTemp + " C")
  } catch {}

  $os = Get-CimInstance Win32_OperatingSystem
  $ramTot = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
  $ramUsed = [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB, 1)
  $ramPct = [math]::Round(($ramUsed / $ramTot) * 100, 1)
  $lp = Get-Process -Name "llama-server" -ErrorAction SilentlyContinue | Select-Object -First 1
  $lpRam = if ($lp) { [math]::Round($lp.WorkingSet64 / 1GB, 2).ToString() + " GiB" } else { "0 GiB" }
  Write-Host ("  Sistem RAM    : " + (Draw-Bar $ramPct) + " " + $ramPct + "% (" + $ramUsed + " / " + $ramTot + " GiB | llama: " + $lpRam + ")") -ForegroundColor Cyan

  Start-Sleep -Seconds 2
}
