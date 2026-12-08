# =============================================================================
# v6node — Windows NAT Exit Node 1-Liner Installer (Windows Service + System Tray)
# Usage (PowerShell Administrator - khuyên dùng để hỗ trợ đa IPv6 & tự chạy nền):
#   $env:HUB_URL='https://api.domain.com'; $env:ENROLL_TOKEN='<tok>'; irm https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-exit.ps1 | iex
#
# Chế độ Portable (không cần quyền Admin, chạy IPv4-only + System Tray):
#   $env:PORTABLE='1'; $env:HUB_URL='https://api.domain.com'; $env:ENROLL_TOKEN='<tok>'; irm https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-exit.ps1 | iex
# =============================================================================

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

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
    throw "RELAY_TRANSPORT không hợp lệ (chỉ hỗ trợ auto | quic | tcp): $RelayTransport"
}

if ($HubUrl -ne '') {
    if ($HubUrl -notmatch '^https?://[A-Za-z0-9._:@\[\]-]+(/[A-Za-z0-9._~:/?#@!%+=-]*)?$') {
        throw "HUB_URL không hợp lệ: $HubUrl"
    }
    if ($HubUrl -like 'http://*' -and -not $AllowInsecure) {
        if ($HubUrl -notmatch '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$)') {
            throw "HUB_URL dùng HTTP không mã hóa bị từ chối (dùng HTTPS hoặc bật `$env:ALLOW_INSECURE_HUB='1'): $HubUrl"
        }
    }
}

$CurrentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$IsAdmin = $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $IsAdmin -and -not $PortableMode) {
    Write-Host "[!] PowerShell không chạy với quyền Administrator — tự động chuyển sang chế độ Portable (IPv4-only + System Tray)." -ForegroundColor Yellow
    Write-Host "    (Để chạy Windows Service nền & cấp phát nhiều IPv6 qua iphlpapi.dll, hãy mở PowerShell 'Run as Administrator' rồi chạy lại lệnh này.)" -ForegroundColor Yellow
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
Write-Host "  v6node — Windows NAT Exit Node Installer ($Repo @ $Version)" -ForegroundColor Cyan
Write-Host "  Mode: $(if ($PortableMode) { 'Portable Tray (IPv4-only)' } else { 'Windows Service + System Tray (Hỗ trợ đa IPv6)' })" -ForegroundColor Cyan
Write-Host "  Dir : $InstallDir | Data: $DataDir" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# 1. Tải & verify SHA-256 binary v6node-windows-amd64.exe
$AssetName = 'v6node-windows-amd64.exe'
$TempDir   = Join-Path ([System.IO.Path]::GetTempPath()) ("v6node-install-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    $StagedBin = Join-Path $TempDir $AssetName
    if ($LocalBin -ne '') {
        if (-not (Test-Path $LocalBin)) {
            throw "Không tìm thấy binary local V6NODE_BIN_LOCAL: $LocalBin"
        }
        Copy-Item -Path $LocalBin -Destination $StagedBin -Force
        Write-Host "[*] Sử dụng binary local: $LocalBin" -ForegroundColor Green
    } else {
        $BaseUrl = if ($Version -eq 'latest') {
            "https://github.com/$Repo/releases/latest/download"
        } else {
            "https://github.com/$Repo/releases/download/$Version"
        }
        $BinUrl  = "$BaseUrl/$AssetName"
        $SumsUrl = "$BaseUrl/SHA256SUMS.txt"

        Write-Host "[1/4] Đang tải $AssetName từ $BinUrl ..."
        Invoke-WebRequest -Uri $BinUrl -OutFile $StagedBin -UseBasicParsing

        Write-Host "[2/4] Đang xác thực chữ ký SHA-256 từ SHA256SUMS.txt ..."
        $SumsText = (Invoke-WebRequest -Uri $SumsUrl -UseBasicParsing).Content
        $ExpectedHash = ''
        foreach ($line in ($SumsText -split "`r?`n")) {
            $trim = $line.Trim()
            if ($trim -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                if ($Matches[2].Trim() -eq $AssetName) {
                    $ExpectedHash = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }
        if ($ExpectedHash -eq '') {
            throw "Không tìm thấy checksum SHA-256 cho $AssetName trong SHA256SUMS.txt — hủy cài đặt!"
        }
        $ActualHash = (Get-FileHash -Path $StagedBin -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 KHÔNG KHỚP cho $AssetName! (kỳ vọng=$ExpectedHash, thực tế=$ActualHash)"
        }
        Write-Host "      SHA-256 hợp lệ ($($ActualHash.Substring(0, 16))...)" -ForegroundColor Green
    }

    # Dừng các tiến trình v6node cũ (Service & Tray) trước khi thay file .exe
    Write-Host "[3/4] Đang cài đặt binary vào $ExePath ..."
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
    Write-Host "[4/4] Đang cài Windows Service 'v6node-exit' & System Tray Companion..."
    & $ExePath service install -data-dir $DataDir -socket $SocketAddr -relay-transport $RelayTransport
    if ($LASTEXITCODE -ne 0) {
        throw "Cài Windows Service v6node-exit thất bại (exit=$LASTEXITCODE)"
    }
    & $ExePath service start
    if ($LASTEXITCODE -ne 0) {
        throw "Khởi động Windows Service v6node-exit thất bại (exit=$LASTEXITCODE)"
    }

    # Chờ loopback control socket 127.0.0.1:18039 sẵn sàng
    $Ready = $false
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
            Write-Warning "Dịch vụ v6node-exit khởi động chậm — thử ghi danh ngay..."
        }
        $NeedEnroll = $true
        if (-not $ForceReenroll -and $Ready) {
            try {
                $stObj = ($stOut | ConvertFrom-Json)
                if ($stObj.enrolled -eq $true -and $stObj.hub_connected -eq $true) {
                    Write-Host "[*] Máy này đã kết nối Hub bình thường — giữ nguyên danh tính cũ." -ForegroundColor Cyan
                    $NeedEnroll = $false
                }
            } catch {
                $NeedEnroll = $true
            }
        }
        if ($NeedEnroll) {
            Write-Host "      Đang ghi danh NAT Exit Node vào Central Hub ($HubUrl)..."
            & $ExePath enroll -socket $SocketAddr -hub-url $HubUrl -token $EnrollToken
            if ($LASTEXITCODE -ne 0) {
                throw "Ghi danh (enroll) thất bại! Kiểm tra lại HUB_URL và ENROLL_TOKEN."
            }
        }
    }

    # Đăng ký tự mở System Tray Companion khi đăng nhập Windows & khởi chạy ngay
    $TrayCmd = "`"$ExePath`" tray -data-dir `"$DataDir`" -socket `"$SocketAddr`""
    Set-ItemProperty -Path $RunRegPath -Name 'v6nodeExitTray' -Value $TrayCmd
    Start-Process -FilePath $ExePath -ArgumentList @('tray', '-data-dir', $DataDir, '-socket', $SocketAddr) -WindowStyle Hidden

    Write-Host ""
    Write-Host "======================================================================" -ForegroundColor Green
    Write-Host "  CÀI ĐẶT v6node NAT EXIT NODE (WINDOWS SERVICE + TRAY) HOÀN TẤT!" -ForegroundColor Green
    Write-Host "  • Service : v6node-exit (chạy nền LocalSystem, tự mở khi khởi động)" -ForegroundColor Green
    Write-Host "  • Tray UI : Biểu tượng xanh/vàng/đỏ đã xuất hiện ở khay hệ thống" -ForegroundColor Green
    Write-Host "  • Firewall: Mở 0 port inbound (chỉ kết nối outbound QUIC/TCP)" -ForegroundColor Green
    Write-Host "======================================================================" -ForegroundColor Green
} else {
    Write-Host "[4/4] Đang khởi chạy v6node NAT Exit ở chế độ Portable Tray..."
    $TrayArgs = @('exit-agent', '-data-dir', $DataDir, '-socket', $SocketAddr, '-relay-transport', $RelayTransport, '-tray')
    if ($HubUrl -ne '') {
        $TrayArgs += @('-hub-url', $HubUrl)
    }
    if ($AllowInsecure) {
        $TrayArgs += '-allow-insecure-hub'
    }
    $RunCmd = "`"$ExePath`" " + ($TrayArgs -join ' ')
    Set-ItemProperty -Path $RunRegPath -Name 'v6nodeExitTray' -Value $RunCmd

    $LaunchArgs = @($TrayArgs)
    if ($EnrollToken -ne '') {
        $LaunchArgs += @('-enroll-token', $EnrollToken)
    }
    Start-Process -FilePath $ExePath -ArgumentList $LaunchArgs -WindowStyle Hidden

    Write-Host ""
    Write-Host "======================================================================" -ForegroundColor Green
    Write-Host "  KHỞI CHẠY v6node NAT EXIT (PORTABLE TRAY) HOÀN TẤT!" -ForegroundColor Green
    Write-Host "  • Biểu tượng v6node đã xuất hiện ở khay hệ thống góc dưới bên phải." -ForegroundColor Green
    Write-Host "  • Lưu ý: Chế độ Portable không có quyền Admin nên chạy ở IPv4-only." -ForegroundColor Yellow
    Write-Host "======================================================================" -ForegroundColor Green
}
