#!/usr/bin/env bash
# 安装 Linux 运行依赖：系统包、Python 库、Go 工具、icpcli、EHole。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/tools/bin"
mkdir -p "$BIN"

need_cmd() {
  command -v "$1" >/dev/null 2>&1
}

if [[ "$(id -u)" -eq 0 ]]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -qq libpcap-dev build-essential curl ca-certificates git unzip tar \
    postgresql postgresql-client nmap python3-pip python3-venv >/dev/null
fi

python3 -m pip install -q -r "$ROOT/requirements.txt"

if ! need_cmd go || ! go version | grep -Eq 'go1\.(2[2-9]|[3-9][0-9])'; then
  GO_VER="${GO_VER:-1.27.5}"
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/go.tgz" "https://go.dev/dl/go${GO_VER}.linux-amd64.tar.gz"
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "$tmp/go.tgz"
  ln -sfn /usr/local/go/bin/go /usr/local/bin/go
  rm -rf "$tmp"
fi
export PATH="/usr/local/go/bin:$PATH"
export GOBIN="$BIN"
export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"

install_go() {
  echo "[go] $1"
  go install "$1"
}

install_go github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
install_go github.com/projectdiscovery/dnsx/cmd/dnsx@latest
install_go github.com/projectdiscovery/httpx/cmd/httpx@latest
install_go github.com/projectdiscovery/katana/cmd/katana@latest
install_go github.com/lc/gau/v2/cmd/gau@latest
install_go github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest
install_go github.com/tomnomnom/waybackurls@latest
install_go github.com/BishopFox/jsluice/cmd/jsluice@latest
install_go github.com/projectdiscovery/tlsx/cmd/tlsx@latest
install_go github.com/projectdiscovery/uncover/cmd/uncover@latest
install_go github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
install_go github.com/projectdiscovery/asnmap/cmd/asnmap@latest
CGO_ENABLED=1 install_go github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

if [[ ! -x "$BIN/icpcli" ]]; then
  tmp="$(mktemp -d)"
  git clone --depth 1 https://github.com/imxw/icp-query-go.git "$tmp/icp-query-go"
  (cd "$tmp/icp-query-go" && go build -o "$BIN/icpcli" .)
  rm -rf "$tmp"
fi
if [[ ! -f "$BIN/icpcli-config.yml" ]]; then
  cat > "$BIN/icpcli-config.yml" <<'EOF'
timeout: 30
retry_times: 10
concurrency: 5
EOF
fi

if [[ ! -x "$BIN/ehole" ]]; then
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/ehole.zip" \
    "https://github.com/EdgeSecurityTeam/EHole/releases/download/v3.1/EHole_linux_amd64.zip"
  unzip -qo "$tmp/ehole.zip" -d "$tmp/dist"
  exe="$(find "$tmp/dist" -type f -iname 'ehole*' ! -name '*.json' ! -name '*.ini' | head -n 1)"
  finger="$(find "$tmp/dist" -type f -name 'finger.json' | head -n 1)"
  if [[ -n "$exe" ]]; then
    cp "$exe" "$BIN/ehole"
    chmod +x "$BIN/ehole"
  fi
  if [[ -n "$finger" ]]; then
    cp "$finger" "$BIN/finger.json"
  fi
  rm -rf "$tmp"
fi

python3 "$ROOT/common/pg_local.py"
echo "[install] linux tools ready in $BIN"
