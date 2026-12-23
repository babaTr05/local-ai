# Canli Context, Hiz ve VRAM Monitoru (llama.cpp b13602+ /slots + /metrics uyumlu)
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

  $healthy = $false
  try {
    $h = Invoke-RestMethod -Uri "http://127.0.0.1:8080/health" -TimeoutSec 2 -ErrorAction Stop
    if ($h.status -eq "ok") { $healthy = $true }
  } catch {}

  if ($healthy) {
    Write-Host "  Sunucu Durumu : " -NoNewline; Write-Host "CALISIYOR (OK)" -ForegroundColor Green
    $nCtx = 131072
    try {
      $models = Invoke-RestMethod -Uri "http://127.0.0.1:8080/v1/models" -TimeoutSec 2 -ErrorAction Stop
      $mId = if ($models.data -and $models.data.Count -gt 0) { Split-Path $models.data[0].id -Leaf } else { "Bilinmiyor" }
      if ($models.data[0].meta.n_ctx) { $nCtx = [int]$models.data[0].meta.n_ctx }
      Write-Host ("  Aktif Model   : " + $mId) -ForegroundColor White
    } catch {}

    # 1. Live /slots info (real active n_prompt_tokens + n_decoded per slot)
    $activeSlots = 0
    $curTokens = 0
    $cachedTokens = 0
    try {
      $slots = Invoke-RestMethod -Uri "http://127.0.0.1:8080/slots" -TimeoutSec 2 -ErrorAction Stop
      foreach ($sl in $slots) {
        if ($sl.n_ctx) { $nCtx = [int]$sl.n_ctx }
        $pt = if ($sl.n_prompt_tokens) { [int]$sl.n_prompt_tokens } else { 0 }
        $pc = if ($sl.n_prompt_tokens_cache) { [int]$sl.n_prompt_tokens_cache } else { 0 }
        $dec = if ($sl.next_token -and $sl.next_token.Count -gt 0 -and $sl.next_token[0].n_decoded) { [int]$sl.next_token[0].n_decoded } else { 0 }
        $tot = $pt + $dec
        if ($sl.is_processing) { $activeSlots++ }
        if ($tot -gt $curTokens) { $curTokens = $tot }
        if ($pc -gt $cachedTokens) { $cachedTokens = $pc }
      }
    } catch {}

    # 2. /metrics info (b13602 counters: n_tokens_max + live/avg tok/s)
    $peakTokens = 0
    $liveEval = 0.0
    $avgEval = 0.0
    $avgPrompt = 0.0
    $reqsProc = $activeSlots
    try {
      $mText = (Invoke-WebRequest -Uri "http://127.0.0.1:8080/metrics" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop).Content
      $getM = {
        param($name)
        if ($mText -match "(?m)^$name(?:\{[^}]*\})?\s+([0-9\.eE\+\-]+)") { return [double]$Matches[1] }
        return $null
      }
      $nMax = & $getM "llamacpp:n_tokens_max"
      if ($null -ne $nMax) { $peakTokens = [int]$nMax }
      $eLive = & $getM "llamacpp:predicted_tokens_seconds"
      if ($null -ne $eLive) { $liveEval = $eLive }
      $eTot = & $getM "llamacpp:tokens_predicted_total"
      $eSec = & $getM "llamacpp:tokens_predicted_seconds_total"
      if ($eTot -and $eSec -and $eSec -gt 0) { $avgEval = $eTot / $eSec }
      $pTot = & $getM "llamacpp:prompt_tokens_total"
      $pSec = & $getM "llamacpp:prompt_seconds_total"
      if ($pTot -and $pSec -and $pSec -gt 0) { $avgPrompt = $pTot / $pSec }
      $rp = & $getM "llamacpp:requests_processing"
      if ($null -ne $rp) { $reqsProc = [int]$rp }
    } catch {}

    $dispTokens = if ($curTokens -gt 0) { $curTokens } else { $peakTokens }
    $modeLabel = if ($curTokens -gt 0) { "Canli" } elseif ($peakTokens -gt 0) { "Oturum Zirve (Bosta)" } else { "Bos" }
    $pct = if ($nCtx -gt 0) { [math]::Round(($dispTokens / $nCtx) * 100, 1) } else { 0.0 }

    Write-Host ""
    Write-Host ("  Context / KV  : " + (Draw-Bar $pct) + " " + $pct + "% (" + $dispTokens + " / " + $nCtx + " tok) [" + $modeLabel + "]") -ForegroundColor Yellow
    if ($cachedTokens -gt 0) {
      Write-Host ("  KV Cache Hit  : " + $cachedTokens + " tok (aktif slot)") -ForegroundColor DarkYellow
    }
    $evalStr = if ($liveEval -gt 0) { [math]::Round($liveEval, 2).ToString() + " tok/s (canli) | ort: " + [math]::Round($avgEval, 1) + " tok/s" } elseif ($avgEval -gt 0) { [math]::Round($avgEval, 1).ToString() + " tok/s (oturum ort.)" } else { "-" }
    $promptStr = if ($avgPrompt -gt 0) { [math]::Round($avgPrompt, 1).ToString() + " tok/s (oturum ort.)" } else { "-" }
    Write-Host ("  Uretim Hizi   : " + $evalStr) -ForegroundColor Green
    Write-Host ("  Prompt Hizi   : " + $promptStr)
    Write-Host ("  Aktif Slot    : " + $reqsProc)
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
