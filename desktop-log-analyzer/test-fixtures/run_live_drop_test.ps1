param(
    [switch]$CleanOnly
)

$ErrorActionPreference = 'Stop'
$fixtureDir = Split-Path -Parent $MyInvocation.MyCommand.Path

$dstLog = Join-Path $env:LOCALAPPDATA 'Temp\test_threats_all_in_one.log'
$dstQr  = Join-Path $env:USERPROFILE 'Downloads\test_phishing_qr.png'
$dstDl  = Join-Path $env:USERPROFILE 'Downloads\test_disguised_download.pdf.bat'

$waTempDir = Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Packages') -Filter '5319275A.WhatsAppDesktop_*' -Directory -ErrorAction SilentlyContinue |
    Select-Object -First 1 |
    ForEach-Object { Join-Path $_.FullName 'TempState' }
$dstWaQr  = if ($waTempDir -and (Test-Path $waTempDir)) { Join-Path $waTempDir 'wa_friend_qr.png' } else { $null }
$dstWaApk = if ($waTempDir -and (Test-Path $waTempDir)) { Join-Path $waTempDir 'wa_friend_gift.apk' } else { $null }

if ($CleanOnly) {
    Remove-Item $dstLog, $dstQr, $dstDl -Force -ErrorAction SilentlyContinue
    if ($dstWaQr) { Remove-Item $dstWaQr -Force -ErrorAction SilentlyContinue }
    if ($dstWaApk) { Remove-Item $dstWaApk -Force -ErrorAction SilentlyContinue }
    Write-Output 'Cleaned up temporary test files from Temp, Downloads, and WhatsApp TempState.'
    exit 0
}

Copy-Item (Join-Path $fixtureDir 'test_threats_all_in_one.log') $dstLog -Force
Copy-Item (Join-Path $fixtureDir 'test_phishing_qr.png') $dstQr -Force
Copy-Item (Join-Path $fixtureDir 'test_disguised_download.pdf.bat') $dstDl -Force

$zoneStream = "[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=https://mail.example.org/`r`nHostUrl=http://bit.ly/fake-invoice-dl`r`n"
Set-Content -Path "${dstDl}:Zone.Identifier" -Value $zoneStream -Encoding Ascii

if ($dstWaQr -and $dstWaApk) {
    Copy-Item (Join-Path $fixtureDir 'test_phishing_qr.png') $dstWaQr -Force
    Set-Content -Path $dstWaApk -Value 'Harmless test placeholder for WhatsApp transfer detection.' -Encoding Ascii
}

Write-Output "Copied test artifacts to automatically watched folders:"
Write-Output "  [LOG + LINKS + MSGS] $dstLog"
Write-Output "  [QR IMAGE]           $dstQr"
Write-Output "  [DOWNLOAD + ZONEID]  $dstDl"
if ($dstWaQr) {
    Write-Output "  [WHATSAPP QR]        $dstWaQr"
    Write-Output "  [WHATSAPP APK STUB]  $dstWaApk"
}
Write-Output ""
Write-Output "If CYBERSECURE LogGuard is open, watch for automatic Toast/banner alerts (or click 'Rescan Now')."
Write-Output "You can also copy any phishing line from test_threats_all_in_one.log (Ctrl+C) to trigger Clipboard Shield instantly."
Write-Output "When done testing, run with -CleanOnly to remove these temporary copies:"
Write-Output "  powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -CleanOnly"
