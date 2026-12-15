<#
.SYNOPSIS
  Dynamic strategy auto-tuner (TCP + QUIC) anchored on ALT11.
#>
param(
    [int]$MaxDistance = 2,
    [int]$TcpLimit = 45,
    [int]$QuicLimit = 15,
    [switch]$Extended
)

$ErrorActionPreference = 'Stop'
$ScriptDir = $PSScriptRoot
$RootDir   = Split-Path -Parent $ScriptDir
$WinwsExe  = Join-Path $RootDir 'bin\winws.exe'
$TargetsFile = Join-Path $ScriptDir 'targets.txt'

if (-not (Test-Path -LiteralPath $WinwsExe)) {
    Write-Host "[ERROR] bin\winws.exe not found!" -ForegroundColor Red
    exit 1
}

# Подключаем генератор стратегий
. "$ScriptDir\generate_strategies.ps1"

function Show-Banner {
    Clear-Host
    $null = [Console]::OutputEncoding
    $orange = "$([char]27)[38;2;255;120;0m"
    $reset  = "$([char]27)[0m"

    $art = @'
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
@                      ----************                    @
@                --------==       -            -           @
@           :-------         ======-============+.         @
@         --------- :=============-  .===========:         @
@       :-------::   :============-    -=======+*          @
@      ----:           -=========:  :=         .%%:        @
@            .:------:            --      ...     #        @
@      .--------------=              $$$$$$$$$$$$-.        @
@    :--------------=. $$$$$$$$$$$$$$$$$$$$$$$$$$-.        @
@    :--------------=. $$$$$$$$$$$$$$$$$$$$$$$$$$-.        @
@    :-------------==. $$$$$$$$$$$$$$$$$$$$$$$$#:..        @
@    :-------------==. $$$$RESERV$$$$$$$$$$$=....+%%       @
@    :-------------==*-          ---=  $$$$$$ ####%%       @
@    :-------------==+%%%%%%%%%%%%%  = $$$$$$ ####%%       @
@    :--------------========######%% = $$$$$$  ###%%+      @
@    :----------------===========##% = $$$$$$$ ####%+      @
@    :-----------------==========+##%= $$$$$$$ ####%+      @
@    :-------------------==========##-  $$$$$$ ####%+      @
@     -------------------===========##: $$$$$$ ####%+      @
@     --------------------==========##: $$$$$$ ####%%+     @
@      --------------------=========*#: $$$$$$ .####%+     @
@      .--------------------=========+: $$$$$$ .####=.     @
@       .:::::--------------==========: $$$$$$ .##--:#+    @
@       .-----:::::::--------=========: $$$$$$ .#-:*#%+    @
@       .------------:::::::::::::::::          :*####%    @
@        ---------------------========          +###*-     @
@             ----------------========-          ##+       @
@                           --=========          =         @
@                                     =                    @
@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
'@
    Write-Host "$orange$art$reset"
    Write-Host "  [ RESERV STRATEGY AUTO-TUNER ]" -ForegroundColor DarkYellow
    Write-Host ""
}

function Get-TestUrls {
    $urls = @()
    if (Test-Path -LiteralPath $TargetsFile) {
        foreach ($line in (Get-Content -LiteralPath $TargetsFile)) {
            if ($line -match '^\s*\w+\s*=\s*"(https?://[^"]+)"') {
                $urls += $Matches[1]
            }
        }
    }
    if ($urls.Count -eq 0) {
        $urls = @('https://discord.com', 'https://youtube.com', 'https://discord.gg')
    }
    return $urls
}

function Stop-Winws {
    Get-Process -Name 'winws' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

function Test-Strategy {
    param(
        [string]$ArgString,
        [string[]]$Urls,
        [switch]$CheckQuic
    )
    Stop-Winws
    Start-Sleep -Milliseconds 150

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $WinwsExe
    $psi.Arguments = $ArgString
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardError = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    Start-Sleep -Milliseconds 450

    if ($proc.HasExited) {
        return @{ Valid = $false; Score = 0; Total = $Urls.Count }
    }

    $passed = 0
    if ($CheckQuic) {
        # Отправляем реальный QUIC Initial пакет по UDP:443 и ждём ответ сервера
        $quicBin = Join-Path $RootDir 'bin\quic_initial_www_google_com.bin'
        $payload = if (Test-Path -LiteralPath $quicBin) { [IO.File]::ReadAllBytes($quicBin) } else { [byte[]](0xC0,0x00,0x00,0x00,0x01) + (New-Object byte[] 1195) }

        foreach ($u in $Urls) {
            $targetHost = ([Uri]$u).Host
            $udp = New-Object System.Net.Sockets.UdpClient
            try {
                $udp.Client.ReceiveTimeout = 1500
                $udp.Connect($targetHost, 443)
                [void]$udp.Send($payload, $payload.Length)
                $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $resp = $udp.Receive([ref]$ep)
                if ($resp.Length -gt 0) { $passed++ }
            } catch {
                # Таймаут или сброс — QUIC заблокирован
            } finally {
                $udp.Close()
            }
        }
    } else {
        foreach ($u in $Urls) {
            $out = & curl.exe -s -I -L --tlsv1.2 --max-time 4 -o NUL -w "%{http_code}" $u 2>$null
            if ($out -match '^[234]\d\d$') { $passed++ }
        }
    }

    Stop-Winws
    return @{ Valid = $true; Score = $passed; Total = $Urls.Count }
}


# --- MAIN ---
Show-Banner

# Проверка прав администратора (нужны для драйвера WinDivert)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[ERROR] Run as Administrator (WinDivert driver requires elevated privileges)." -ForegroundColor Red
    exit 1
}

$ctx  = New-GeneratorContext
$urls = Get-TestUrls
Write-Host "[INFO] Loaded $($urls.Count) target endpoints from targets.txt" -ForegroundColor Gray

# ФАЗА 1: Поиск рабочей TCP-стратегии
Write-Host "`n--- PHASE 1: TCP Strategy Discovery ---" -ForegroundColor Cyan
$tcpCands = Get-StrategyCandidates -Context $ctx -Scope Tcp -MaxDistance $MaxDistance -Limit $TcpLimit -Extended:$Extended

$bestTcp = $null
$bestTcpScore = -1

foreach ($cand in $tcpCands) {
    $argStr = Get-StrategyArgumentString -Context $ctx -Strategy $cand
    Write-Host -NoNewline ("Testing [{0}] (d={1}) {2} ... " -f $cand.Id, $cand.Distance, $cand.Name)

    $res = Test-Strategy -ArgString $argStr -Urls $urls
    if (-not $res.Valid) {
        Write-Host "INVALID FLAGS" -ForegroundColor DarkGray
        continue
    }

    $color = if ($res.Score -eq $res.Total) { 'Green' } elseif ($res.Score -gt 0) { 'Yellow' } else { 'Red' }
    Write-Host ("{0}/{1}" -f $res.Score, $res.Total) -ForegroundColor $color

    if ($res.Score -gt $bestTcpScore) {
        $bestTcpScore = $res.Score
        $bestTcp = $cand
    }

    # Если пробиты все цели (100%) — останавливаем перебор досрочно
    if ($res.Score -eq $res.Total) {
        Write-Host "[OK] Perfect TCP match found: $($cand.Id)" -ForegroundColor Green
        break
    }
}

if (-not $bestTcp -or $bestTcpScore -eq 0) {
    Write-Host "`n[FAIL] No working TCP strategy found. Try running with -Extended -MaxDistance 3." -ForegroundColor Red
    Stop-Winws
    exit 1
}

# ФАЗА 2: Подбор QUIC (UDP 443) поверх победившей TCP-стратегии
Write-Host "`n--- PHASE 2: QUIC (HTTP/3) Tuning ---" -ForegroundColor Cyan
$quicUrls = @('https://youtube.com', 'https://google.com', 'https://discord.com')
$quicCands = Get-StrategyCandidates -Context $ctx -Base $bestTcp -Scope Quic -MaxDistance 2 -Limit $QuicLimit

$bestFinal = $bestTcp
$bestQuicScore = -1

foreach ($qCand in $quicCands) {
    $argStr = Get-StrategyArgumentString -Context $ctx -Strategy $qCand
    Write-Host -NoNewline ("Testing [{0}] {1} ... " -f $qCand.Id, $qCand.Name)

    $res = Test-Strategy -ArgString $argStr -Urls $quicUrls -CheckQuic
    if (-not $res.Valid) {
        Write-Host "INVALID" -ForegroundColor DarkGray
        continue
    }

    $color = if ($res.Score -eq $res.Total) { 'Green' } elseif ($res.Score -gt 0) { 'Yellow' } else { 'DarkYellow' }
    Write-Host ("{0}/{1}" -f $res.Score, $res.Total) -ForegroundColor $color

    if ($res.Score -gt $bestQuicScore) {
        $bestQuicScore = $res.Score
        $bestFinal = $qCand
    }

    if ($res.Score -eq $res.Total) {
        break
    }
}

# Сохраняем победителя
Save-ActiveStrategy -Context $ctx -Strategy $bestFinal -Result @{
    TcpScore  = "$bestTcpScore/$($urls.Count)"
    QuicScore = "$bestQuicScore/$($quicUrls.Count)"
}

Write-Host "`n==========================================" -ForegroundColor DarkYellow
Write-Host " WINNING STRATEGY SAVED: $($bestFinal.Id)" -ForegroundColor Green
Write-Host " Details: $($bestFinal.Name)" -ForegroundColor White
Write-Host " Saved to: active_strategy.args" -ForegroundColor Gray
Write-Host "==========================================" -ForegroundColor DarkYellow
