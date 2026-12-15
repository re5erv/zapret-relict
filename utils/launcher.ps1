$ErrorActionPreference = 'Stop'
$ScriptDir = $PSScriptRoot
$RootDir   = Split-Path -Parent $ScriptDir
$WinwsExe  = Join-Path $RootDir 'bin\winws.exe'
$ArgsFile  = Join-Path $RootDir 'active_strategy.args'
$JsonFile  = Join-Path $RootDir 'active_strategy.json'
$BannerTxt = Join-Path $ScriptDir 'banner.txt'

Set-Location -LiteralPath $RootDir

function Show-Logo {
    Clear-Host
    $null = [Console]::OutputEncoding
    $o = "$([char]27)[38;2;255;120;0m"
    $r = "$([char]27)[0m"
    if (Test-Path -LiteralPath $BannerTxt) {
        $art = Get-Content -LiteralPath $BannerTxt -Raw
        Write-Host "$o$art$r"
    } else {
        Write-Host "${o}=== RESERV ZAPRET LAUNCHER ===$r"
    }
}

function Start-Bypass {
    Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $lines = & powershell -NoProfile -ExecutionPolicy Bypass -File "$ScriptDir\generate_strategies.ps1" -ExpandActive
    $argStr = ($lines -join ' ').Trim()

    if ([string]::IsNullOrWhiteSpace($argStr)) {
        Write-Host "[ERROR] Failed to expand arguments from active_strategy.args" -ForegroundColor Red
        Read-Host "Press Enter to return to menu"
        return
    }

    Clear-Host
    Write-Host "============================================================" -ForegroundColor DarkYellow
    Write-Host "  RESERV ZAPRET LAUNCHER - ACTIVE" -ForegroundColor Green
    Write-Host "  Close this window or press Ctrl+C to stop bypass." -ForegroundColor Gray
    Write-Host "============================================================" -ForegroundColor DarkYellow
    Write-Host ""

    & $WinwsExe ($argStr -split ' ')
}

# Если стратегии ещё нет — сразу запускаем первичный подбор
if (-not (Test-Path -LiteralPath $ArgsFile)) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File "$ScriptDir\autotune.ps1"
    if (Test-Path -LiteralPath $ArgsFile) {
        Start-Bypass
    } else {
        Read-Host "Auto-tuning did not save a strategy. Press Enter to exit"
        exit 1
    }
}

# Главное меню
while ($true) {
    Show-Logo
    $cur = "Custom active_strategy.args"
    if (Test-Path -LiteralPath $JsonFile) {
        try {
            $j = Get-Content -LiteralPath $JsonFile -Raw | ConvertFrom-Json
            $cur = "$($j.Id) | $($j.Name)"
        } catch {}
    }

    Write-Host ""
    Write-Host "  Active strategy: " -NoNewline
    Write-Host $cur -ForegroundColor Cyan
    Write-Host "  ------------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  [1] Start Bypass (Active Strategy)"
    Write-Host "  [2] Re-run Auto-Tuner (Quick: Distance 1-2)"
    Write-Host "  [3] Re-run Auto-Tuner (Deep Extended: Distance 3)"
    Write-Host "  [0] Exit"
    Write-Host "  ------------------------------------------------------------" -ForegroundColor DarkGray

    $choice = Read-Host "  Select action"
    switch ($choice) {
        '1' { Start-Bypass }
        '2' {
            Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $ArgsFile, $JsonFile -Force -ErrorAction SilentlyContinue
            & powershell -NoProfile -ExecutionPolicy Bypass -File "$ScriptDir\autotune.ps1"
            if (Test-Path -LiteralPath $ArgsFile) { Start-Bypass }
        }
        '3' {
            Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $ArgsFile, $JsonFile -Force -ErrorAction SilentlyContinue
            & powershell -NoProfile -ExecutionPolicy Bypass -File "$ScriptDir\autotune.ps1" -Extended -MaxDistance 3 -TcpLimit 120
            if (Test-Path -LiteralPath $ArgsFile) { Start-Bypass }
        }
        '0' {
            Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            exit 0
        }
    }
}
