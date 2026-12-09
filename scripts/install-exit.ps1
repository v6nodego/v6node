# =============================================================================
# v6node - Windows NAT Exit Node 1-Liner Installer (Windows Service + System Tray)
# Usage (PowerShell Administrator - khuyen dung de ho tro da IPv6 & chay nen):
#   $env:HUB_URL='https://api.domain.com'; $env:ENROLL_TOKEN='<tok>'; irm https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-exit.ps1 | iex
#
# Portable mode (khong can Admin, chay IPv4-only + System Tray):
#   $env:PORTABLE='1'; $env:HUB_URL='https://api.domain.com'; $env:ENROLL_TOKEN='<tok>'; irm https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-exit.ps1 | iex
# =============================================================================

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Download-FastFile {
    param([string]$Uri, [string]$OutFile)
    $curlCmd = Get-Command 'curl.exe' -ErrorAction SilentlyContinue
    if ($null -ne $curlCmd) {
        & $curlCmd.Source -fsSL --tlsv1.2 -o $OutFile $Uri
        if ($LASTEXITCODE -eq 0 -and (Test-Path $OutFile)) {
            return
        }
    }
    $wc = New-Object System.Net.WebClient
    try {
        $wc.DownloadFile($Uri, $OutFile)
    } finally {
        $wc.Dispose()
    }
}

$Repo            = if ($env:GITHUB_REPO)     { $env:GITHUB_REPO }     else { 'v6nodego/v6node' }
$Version         = if ($env:VERSION)         { $env:VERSION }         else { 'latest' }
$HubUrl          = if ($env:HUB_URL)         { $env:HUB_URL.Trim().TrimEnd('/') } else { '' }
$EnrollToken     = if ($env:ENROLL_TOKEN)    { $env:ENROLL_TOKEN.Trim() }         else { '' }
$RelayTransport  = if ($env:RELAY_TRANSPORT) { $env:RELAY_TRANSPORT.Trim() }      else { 'auto' }
$PortableMode    = ($env:PORTABLE -eq '1' -or $env:PORTABLE -eq 'true')
$AllowInsecure   = ($env:ALLOW_INSECURE_HUB -eq '1' -or $env:ALLOW_INSECURE_HUB -eq 'true')
$ForceReenroll   = ($env:FORCE_REENROLL -eq '1' -or $env:FORCE_REENROLL -eq 'true')
$LocalBin        = if ($env:V6NODE_BIN_LOCAL) { $env:V6NODE_BIN_LOCAL } else { '' }
$SocketAddr      = 'tcp://127.0.0.1:18039'

if ($RelayTransport -notin @('auto', 'quic', 'tcp')) {
    throw "RELAY_TRANSPORT khong hop le (chi ho tro auto | quic | tcp): $RelayTransport"
}

if ($HubUrl -ne '') {
    if ($HubUrl -notmatch '^https?://[A-Za-z0-9._:@\[\]-]+(/[A-Za-z0-9._~:/?#@!%+=-]*)?$') {
        throw "HUB_URL khong hop le: $HubUrl"
    }
    if ($HubUrl -like 'http://*' -and -not $AllowInsecure) {
        if ($HubUrl -notmatch '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$)') {
            throw "HUB_URL dung HTTP khong ma hoa bi tu choi (dung HTTPS hoac dat `$env:ALLOW_INSECURE_HUB='1'): $HubUrl"
        }
    }
}

$CurrentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$IsAdmin = $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $IsAdmin -and -not $PortableMode) {
    Write-Host "[!] PowerShell khong chay voi quyen Administrator - tu dong chuyen sang che do Portable (IPv4-only + System Tray)." -ForegroundColor Yellow
    Write-Host "    (De chay Windows Service nen & cap phat nhieu IPv6 qua iphlpapi.dll, hay mo PowerShell 'Run as Administrator' roi chay lai.)" -ForegroundColor Yellow
    $PortableMode = $true
}

$InstallDir = if ($env:INSTALL_DIR) {
    $env:INSTALL_DIR
} elseif ($PortableMode) {
    Join-Path $env:LOCALAPPDATA 'v6node'
} else {
    Join-Path $env:ProgramFiles 'v6node'
}

$DataDir = if ($env:DATA_DIR) {
    $env:DATA_DIR
} elseif ($PortableMode) {
    Join-Path $InstallDir 'data'
} else {
    Join-Path $env:ProgramData 'v6node-exit'
}

$ExePath = Join-Path $InstallDir 'v6node.exe'

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  v6node - Windows NAT Exit Node Installer ($Repo @ $Version)" -ForegroundColor Cyan
Write-Host "  Mode: $(if ($PortableMode) { 'Portable Tray (IPv4-only)' } else { 'Windows Service + System Tray (Ho tro da IPv6)' })" -ForegroundColor Cyan
Write-Host "  Dir : $InstallDir | Data: $DataDir" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# 1. Tai va xac thuc SHA-256 binary v6node-windows-amd64.exe
$AssetName = 'v6node-windows-amd64.exe'
$TempDir   = Join-Path ([System.IO.Path]::GetTempPath()) ("v6node-install-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    $StagedBin = Join-Path $TempDir $AssetName
    if ($LocalBin -ne '') {
        if (-not (Test-Path $LocalBin)) {
            throw "Khong tim thay binary local V6NODE_BIN_LOCAL: $LocalBin"
        }
        Copy-Item -Path $LocalBin -Destination $StagedBin -Force
        Write-Host "[*] Su dung binary local: $LocalBin" -ForegroundColor Green
    } else {
        $BaseUrl = if ($Version -eq 'latest') {
            "https://github.com/$Repo/releases/latest/download"
        } else {
            "https://github.com/$Repo/releases/download/$Version"
        }
        $BinUrl  = "$BaseUrl/$AssetName"
        $SumsUrl = "$BaseUrl/SHA256SUMS.txt"

        Write-Host "[1/4] Dang tai $AssetName tu $BinUrl ..."
        Download-FastFile -Uri $BinUrl -OutFile $StagedBin

        Write-Host "[2/4] Dang xac thuc chu ky SHA-256 tu SHA256SUMS.txt ..."
        $SumsFile = Join-Path $TempDir 'SHA256SUMS.txt'
        Download-FastFile -Uri $SumsUrl -OutFile $SumsFile
        $ExpectedHash = ''
        foreach ($line in (Get-Content -Path $SumsFile)) {
            $trim = $line.Trim()
            if ($trim -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                if ($Matches[2].Trim() -eq $AssetName) {
                    $ExpectedHash = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }
        if ($ExpectedHash -eq '') {
            throw "Khong tim thay checksum SHA-256 cho $AssetName trong SHA256SUMS.txt - huy cai dat!"
        }
        $ActualHash = (Get-FileHash -Path $StagedBin -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 KHONG KHOP cho $AssetName! (ky vong=$ExpectedHash, thuc te=$ActualHash)"
        }
        Write-Host "      SHA-256 hop le ($($ActualHash.Substring(0, 16))...)" -ForegroundColor Green
    }

    # Dung cac tien trinh v6node cu (Service & Tray) truoc khi thay file .exe
    Write-Host "[3/4] Dang cai dat binary vao $ExePath ..."
    if (-not $PortableMode) {
        $svc = Get-Service -Name 'v6node-exit' -ErrorAction SilentlyContinue
        if ($null -ne $svc -and $svc.Status -ne 'Stopped') {
            Stop-Service -Name 'v6node-exit' -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
    }
    Get-Process -Name 'v6node' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400

    Copy-Item -Path $StagedBin -Destination $ExePath -Force
} finally {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}

$RunRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (-not (Test-Path $RunRegPath)) {
    New-Item -Path $RunRegPath -Force | Out-Null
}

if (-not $PortableMode) {
    Write-Host "[4/4] Dang cai Windows Service 'v6node-exit' & System Tray Companion..."
    & $ExePath service install -data-dir $DataDir -socket $SocketAddr -relay-transport $RelayTransport
    if ($LASTEXITCODE -ne 0) {
        throw "Cai Windows Service v6node-exit that bai (exit=$LASTEXITCODE)"
    }
    & $ExePath service start
    if ($LASTEXITCODE -ne 0) {
        throw "Khoi dong Windows Service v6node-exit that bai (exit=$LASTEXITCODE)"
    }

    # Cho loopback control socket 127.0.0.1:18039 san sang
    $Ready = $false
    $stOut = $null
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 250
        $TokenFile = Join-Path $DataDir 'local.token'
        if (Test-Path $TokenFile) {
            try {
                $env:V6NODE_LOCAL_TOKEN = (Get-Content -Raw -Path $TokenFile).Trim()
                $stOut = & $ExePath status -socket $SocketAddr -json 2>$null
                if ($LASTEXITCODE -eq 0 -and $stOut) {
                    $Ready = $true
                    break
                }
            } catch {
                # retry
            }
        }
    }

    if ($HubUrl -ne '' -and $EnrollToken -ne '') {
        if (-not $Ready) {
            Write-Warning "Dich vu v6node-exit khoi dong cham - thu ghi danh ngay..."
        }
        $NeedEnroll = $true
        if (-not $ForceReenroll -and $Ready) {
            try {
                $stObj = (($stOut -join "`n") | ConvertFrom-Json)
                if ($stObj.enrolled -eq $true -and $stObj.hub_connected -eq $true) {
                    Write-Host "[*] May nay da ket noi Hub binh thuong - giu nguyen danh tinh cu." -ForegroundColor Cyan
                    $NeedEnroll = $false
                }
            } catch {
                $NeedEnroll = $true
            }
        }
        if ($NeedEnroll) {
            Write-Host "      Dang ghi danh NAT Exit Node vao Central Hub ($HubUrl)..."
            & $ExePath enroll -socket $SocketAddr -hub-url $HubUrl -token $EnrollToken
            if ($LASTEXITCODE -ne 0) {
                throw "Ghi danh (enroll) that bai! Kiem tra lai HUB_URL va ENROLL_TOKEN."
            }
        }
    }

    # Dang ky tu mo System Tray Companion an hoan toan (khong mo cua so terminal) & khoi chay ngay
    $TrayArgStr = "tray -data-dir `"$DataDir`" -socket `"$SocketAddr`""
    $ConhostPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
    if (Test-Path $ConhostPath) {
        $HeadlessArgs = "--headless `"$ExePath`" $TrayArgStr"
        $TrayCmd = "`"$ConhostPath`" $HeadlessArgs"
        Set-ItemProperty -Path $RunRegPath -Name 'v6nodeExitTray' -Value $TrayCmd
        Start-Process -FilePath $ConhostPath -ArgumentList $HeadlessArgs -WindowStyle Hidden
    } else {
        $TrayCmd = "`"$ExePath`" $TrayArgStr"
        Set-ItemProperty -Path $RunRegPath -Name 'v6nodeExitTray' -Value $TrayCmd
        Start-Process -FilePath $ExePath -ArgumentList $TrayArgStr -WindowStyle Hidden
    }

    Write-Host ""
    Write-Host "======================================================================" -ForegroundColor Green
    Write-Host "  CAI DAT v6node NAT EXIT NODE (WINDOWS SERVICE + TRAY) HOAN TAT!" -ForegroundColor Green
    Write-Host "  * Service : v6node-exit (chay nen LocalSystem, tu mo khi khoi dong)" -ForegroundColor Green
    Write-Host "  * Tray UI : Bieu tuong xanh/vang/do da xuat hien o khay he thong" -ForegroundColor Green
    Write-Host "  * Firewall: Mo 0 port inbound (chi ket noi outbound QUIC/TCP)" -ForegroundColor Green
    Write-Host "======================================================================" -ForegroundColor Green
} else {
    Write-Host "[4/4] Dang khoi chay v6node NAT Exit o che do Portable Tray..."
    $BaseArgParts = @(
        'exit-agent',
        "-data-dir `"$DataDir`"",
        "-socket `"$SocketAddr`"",
        "-relay-transport $RelayTransport",
        '-tray'
    )
    if ($HubUrl -ne '') {
        $BaseArgParts += "-hub-url `"$HubUrl`""
    }
    if ($AllowInsecure) {
        $BaseArgParts += '-allow-insecure-hub'
    }
    $RunArgStr = $BaseArgParts -join ' '
    $LaunchArgStr = $RunArgStr
    if ($EnrollToken -ne '') {
        $LaunchArgStr = "$LaunchArgStr -enroll-token `"$EnrollToken`""
    }
    $ConhostPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
    if (Test-Path $ConhostPath) {
        $RunCmd = "`"$ConhostPath`" --headless `"$ExePath`" $RunArgStr"
        Set-ItemProperty -Path $RunRegPath -Name 'v6nodeExitTray' -Value $RunCmd
        Start-Process -FilePath $ConhostPath -ArgumentList "--headless `"$ExePath`" $LaunchArgStr" -WindowStyle Hidden
    } else {
        $RunCmd = "`"$ExePath`" $RunArgStr"
        Set-ItemProperty -Path $RunRegPath -Name 'v6nodeExitTray' -Value $RunCmd
        Start-Process -FilePath $ExePath -ArgumentList $LaunchArgStr -WindowStyle Hidden
    }

    Write-Host ""
    Write-Host "======================================================================" -ForegroundColor Green
    Write-Host "  KHOI CHAY v6node NAT EXIT (PORTABLE TRAY) HOAN TAT!" -ForegroundColor Green
    Write-Host "  * Bieu tuong v6node da xuat hien o khay he thong goc duoi ben phai." -ForegroundColor Green
    Write-Host "  * Luu y: Che do Portable khong co quyen Admin nen chay o IPv4-only." -ForegroundColor Yellow
    Write-Host "======================================================================" -ForegroundColor Green
}
