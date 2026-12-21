# 下载并安装 EHole 到 step7_auto/bin
# 原因：本机 GitHub 常被代理解析到 198.18.x（fake-ip），Python/默认 curl 易 SSL 失败；
# 用 curl --ssl-no-revoke 直连 release 更稳。
$ErrorActionPreference = "Stop"
$bin = Join-Path $PSScriptRoot "bin"
New-Item -ItemType Directory -Force -Path $bin | Out-Null
$zip = Join-Path $bin "ehole.zip"
$url = "https://github.com/EdgeSecurityTeam/EHole/releases/download/v3.1/EHole_windows_amd64.zip"

Write-Host "[install] download $url"
curl.exe -L --ssl-no-revoke --http1.1 --connect-timeout 20 --max-time 180 -A "Mozilla/5.0" -o $zip $url
if (-not (Test-Path $zip) -or (Get-Item $zip).Length -lt 500000) {
    throw "download failed or too small"
}
$dist = Join-Path $bin "ehole_dist"
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
Expand-Archive -Path $zip -DestinationPath $dist -Force
$exe = Get-ChildItem $dist -Recurse -Filter "*.exe" | Where-Object { $_.Name -notlike "._*" } | Select-Object -First 1
$finger = Get-ChildItem $dist -Recurse -Filter "finger.json" | Where-Object { $_.Name -notlike "._*" } | Select-Object -First 1
$cfg = Get-ChildItem $dist -Recurse -Filter "config.ini" | Where-Object { $_.Name -notlike "._*" } | Select-Object -First 1
if (-not $exe -or -not $finger) { throw "zip missing exe/finger.json" }
Copy-Item $exe.FullName (Join-Path $bin "ehole.exe") -Force
Copy-Item $finger.FullName (Join-Path $bin "finger.json") -Force
if ($cfg) { Copy-Item $cfg.FullName (Join-Path $bin "config.ini") -Force }
Write-Host "[install] ok ehole.exe=$([math]::Round((Get-Item (Join-Path $bin 'ehole.exe')).Length/1MB,1))MB finger.json=$((Get-Item (Join-Path $bin 'finger.json')).Length)B"
& (Join-Path $bin "ehole.exe") 2>&1 | Select-Object -First 8
