#!/usr/bin/env bash
# 下载 Linux 版 EHole 到 tools/bin
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$ROOT/tools/bin"
mkdir -p "$BIN"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
url="https://github.com/EdgeSecurityTeam/EHole/releases/download/v3.1/EHole_linux_amd64.zip"
curl -fL --connect-timeout 20 --max-time 180 -A "Mozilla/5.0" -o "$tmp/ehole.zip" "$url"
unzip -qo "$tmp/ehole.zip" -d "$tmp/dist"
exe="$(find "$tmp/dist" -type f \( -iname 'EHole*' -o -iname 'ehole*' \) ! -name '*.json' ! -name '*.ini' ! -name '*.zip' | head -n 1)"
finger="$(find "$tmp/dist" -type f -name 'finger.json' | head -n 1)"
if [[ -z "$exe" ]]; then
  echo "未找到 EHole 可执行文件" >&2
  exit 1
fi
cp "$exe" "$BIN/ehole"
chmod +x "$BIN/ehole"
if [[ -n "$finger" ]]; then
  cp "$finger" "$BIN/finger.json"
fi
echo "[install] ok ehole=$BIN/ehole"
"$BIN/ehole" 2>&1 | head -n 8 || true
