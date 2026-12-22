@echo off
chcp 65001 >nul
title Yerel LLM Model Secici (127.0.0.1:8080)
:menu
cls
echo ==========================================================
echo   YEREL LLM MODEL SECICI  (128K Context - CUDA RTX 5070)
echo ==========================================================
echo.
echo   [1] Qwen4-35B-A3B (IQ3_M)   - En hizli 35B + Engram (~82 t/s)
echo   [2] Qwen3.5-35B-A3B (IQ4_XS) - En dengeli Turkce/kod (~74 t/s)
echo   [3] Qwen3.5-9B (Q6_K)       - Tam VRAM, anlik yanit (~85 t/s)
echo   [4] Canli Monitoru Ac       - Context / Hiz / VRAM ekrani
echo   [5] Aktif Sunucuyu Durdur
echo   [0] Cikis
echo.
set /p secim="Seciminiz (0-5): "

if "%secim%"=="1" (
  start "Qwen4-35B-A3B (128K)" powershell.exe -NoExit -ExecutionPolicy Bypass -File "C:\llama-cpp\scripts\start-qwen4-35b.ps1"
  goto menu
)
if "%secim%"=="2" (
  start "Qwen3.5-35B-A3B (128K)" powershell.exe -NoExit -ExecutionPolicy Bypass -File "C:\llama-cpp\scripts\start-qwen35-35b.ps1"
  goto menu
)
if "%secim%"=="3" (
  start "Qwen3.5-9B (128K)" powershell.exe -NoExit -ExecutionPolicy Bypass -File "C:\llama-cpp\scripts\start-qwen35-9b.ps1"
  goto menu
)
if "%secim%"=="4" (
  start "llama.cpp Canli Monitor" powershell.exe -ExecutionPolicy Bypass -File "C:\llama-cpp\scripts\monitor.ps1"
  goto menu
)
if "%secim%"=="5" (
  powershell.exe -NoProfile -Command "Get-Process -Name 'llama-server' -ErrorAction SilentlyContinue | Stop-Process -Force"
  echo Sunucu durduruldu.
  timeout /t 2 >nul
  goto menu
)
if "%secim%"=="0" exit /b 0
goto menu
