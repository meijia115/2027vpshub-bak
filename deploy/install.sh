#!/usr/bin/env bash
set -euo pipefail

# VPS Hub One-Click Cold-Start Installer / Upgrader
# Supported OS: Debian 12/13, Ubuntu 22.04/24.04 (amd64 / arm64)

VPS_HUB_REPO="${VPS_HUB_REPO:-meijia115/2027vpshub}"
VPS_HUB_VERSION="${VPS_HUB_VERSION:-latest}"
GITHUB_MIRROR="${GITHUB_MIRROR:-}"

log()  { printf '[VPS-Hub] %s\n' "$*"; }
warn() { printf '[VPS-Hub WARN] %s\n' "$*" >&2; }
die()  { printf '[VPS-Hub ERROR] %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
  die "请使用 root 权限运行安装脚本 (sudo bash install.sh)"
fi

if [ ! -f /etc/os-release ]; then
  die "无法识别操作系统 (/etc/os-release 不存在)"
fi
. /etc/os-release
case "${ID:-}" in
  debian|ubuntu) ;;
  *) warn "检测到非 Debian/Ubuntu 系统 (${ID:-unknown})，脚本将尽力继续，建议使用 Debian 12/13 或 Ubuntu 22.04/24.04" ;;
esac

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64) ARCH="amd64"; XRAY_ARCH="64" ;;
  aarch64|arm64) ARCH="arm64"; XRAY_ARCH="arm64-v8a" ;;
  *) die "不支持的 CPU 架构: $RAW_ARCH (仅支持 amd64 与 arm64)" ;;
esac

gh_url() {
  local raw="$1"
  if [ -n "$GITHUB_MIRROR" ]; then
    local prefix="${GITHUB_MIRROR%/}"
    printf '%s/%s' "$prefix" "$raw"
  else
    printf '%s' "$raw"
  fi
}

log "安装基础系统依赖..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl ca-certificates tar unzip jq openssl iptables iptables-persistent netfilter-persistent >/dev/null || \
  apt-get install -y -qq curl ca-certificates tar unzip openssl iptables iptables-persistent >/dev/null

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. 下载并校验 vps-hub 二进制
BIN_NAME="vps-hub-linux-${ARCH}"
if [ "$VPS_HUB_VERSION" = "latest" ]; then
  BASE_DL="https://github.com/${VPS_HUB_REPO}/releases/latest/download"
else
  BASE_DL="https://github.com/${VPS_HUB_REPO}/releases/download/${VPS_HUB_VERSION}"
fi

log "下载 VPS Hub (${ARCH}) 与 SHA256SUMS..."
curl -fsSL "$(gh_url "${BASE_DL}/${BIN_NAME}")" -o "${TMP_DIR}/${BIN_NAME}"
curl -fsSL "$(gh_url "${BASE_DL}/SHA256SUMS")" -o "${TMP_DIR}/SHA256SUMS"

(
  cd "$TMP_DIR"
  grep " ${BIN_NAME}\$" SHA256SUMS > SHA256SUMS.target
  sha256sum -c SHA256SUMS.target
)
install -m 0755 "${TMP_DIR}/${BIN_NAME}" /usr/local/bin/vps-hub

# 2. 安装 Xray-core（若未安装）
if [ ! -x /usr/local/bin/xray ]; then
  log "安装最新 Xray-core (${XRAY_ARCH})..."
  XRAY_TAG="$(curl -fsSL "https://api.github.com/repos/XTLS/Xray-core/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  [ -n "$XRAY_TAG" ] || die "获取 Xray-core 最新版本失败"
  XRAY_ZIP="Xray-linux-${XRAY_ARCH}.zip"
  XRAY_BASE="https://github.com/XTLS/Xray-core/releases/download/${XRAY_TAG}"
  curl -fsSL "$(gh_url "${XRAY_BASE}/${XRAY_ZIP}")" -o "${TMP_DIR}/${XRAY_ZIP}"
  curl -fsSL "$(gh_url "${XRAY_BASE}/${XRAY_ZIP}.dgst")" -o "${TMP_DIR}/${XRAY_ZIP}.dgst"
  EXPECTED_XRAY_SHA="$(awk '/SHA2-256/{print $2}' "${TMP_DIR}/${XRAY_ZIP}.dgst" | tr -d '\r\n')"
  [ -n "$EXPECTED_XRAY_SHA" ] || die "解析 Xray SHA256 校验值失败"
  ACTUAL_XRAY_SHA="$(sha256sum "${TMP_DIR}/${XRAY_ZIP}" | awk '{print $1}')"
  [ "$EXPECTED_XRAY_SHA" = "$ACTUAL_XRAY_SHA" ] || die "Xray SHA256 校验不匹配"

  mkdir -p "${TMP_DIR}/xray" /usr/local/share/xray /usr/local/etc/xray
  unzip -qo "${TMP_DIR}/${XRAY_ZIP}" -d "${TMP_DIR}/xray"
  install -m 0755 "${TMP_DIR}/xray/xray" /usr/local/bin/xray
  [ -f "${TMP_DIR}/xray/geoip.dat" ] && install -m 0644 "${TMP_DIR}/xray/geoip.dat" /usr/local/share/xray/geoip.dat
  [ -f "${TMP_DIR}/xray/geosite.dat" ] && install -m 0644 "${TMP_DIR}/xray/geosite.dat" /usr/local/share/xray/geosite.dat
else
  log "检测到已安装 Xray-core: $(/usr/local/bin/xray version | head -n1)"
fi

# 3. 安装原版 Caddy（若未安装）
if [ ! -x /usr/local/bin/caddy ]; then
  log "安装最新 Caddy (${ARCH})..."
  CADDY_TAG="$(curl -fsSL "https://api.github.com/repos/caddyserver/caddy/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  [ -n "$CADDY_TAG" ] || die "获取 Caddy 最新版本失败"
  CADDY_VER="${CADDY_TAG#v}"
  CADDY_TGZ="caddy_${CADDY_VER}_linux_${ARCH}.tar.gz"
  CADDY_BASE="https://github.com/caddyserver/caddy/releases/download/${CADDY_TAG}"
  curl -fsSL "$(gh_url "${CADDY_BASE}/${CADDY_TGZ}")" -o "${TMP_DIR}/${CADDY_TGZ}"
  curl -fsSL "$(gh_url "${CADDY_BASE}/caddy_${CADDY_VER}_checksums.txt")" -o "${TMP_DIR}/caddy_checksums.txt"
  (
    cd "$TMP_DIR"
    grep " ${CADDY_TGZ}\$" caddy_checksums.txt > caddy_checksum.target
    sha512sum -c caddy_checksum.target
  )
  mkdir -p "${TMP_DIR}/caddy" /etc/caddy /etc/caddy/sites-enabled
  tar -xzf "${TMP_DIR}/${CADDY_TGZ}" -C "${TMP_DIR}/caddy" caddy
  install -m 0755 "${TMP_DIR}/caddy/caddy" /usr/local/bin/caddy
else
  log "检测到已安装 Caddy: $(/usr/local/bin/caddy version)"
fi

# 4. 停用冲突防火墙
if systemctl is-active --quiet ufw 2>/dev/null; then
  log "停用冲突的 ufw 服务..."
  systemctl disable --now ufw || true
fi
if systemctl is-active --quiet firewalld 2>/dev/null; then
  log "停用冲突的 firewalld 服务..."
  systemctl disable --now firewalld || true
fi

# 5. 写入带 OOMScoreAdjust=-500 的 systemd unit
log "配置 systemd 服务单元 (OOMScoreAdjust=-500)..."
cat > /etc/systemd/system/xray.service <<'EOF'
[Unit]
Description=Xray Core Service (Managed by VPS Hub)
Documentation=https://github.com/xtls
After=network.target nss-lookup.target

[Service]
Type=simple
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
OOMScoreAdjust=-500
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy Web Server (Managed by VPS Hub)
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=notify
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
OOMScoreAdjust=-500
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/vps-hub.service <<'EOF'
[Unit]
Description=VPS Hub Control Plane
After=network-online.target xray.service caddy.service
Wants=network-online.target

[Service]
Type=simple
User=root
OOMScoreAdjust=-500
ExecStart=/usr/local/bin/vps-hub serve
Restart=always
RestartSec=3s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

# 6. 调用 Go 原生幂等初始化（生成密钥、DB、随机端口/路径/密码、自签证书、冷启动配置）
log "执行 vps-hub init 幂等初始化..."
/usr/local/bin/vps-hub init

# 7. 初始化 iptables / ip6tables 放行规则（置顶 VPSHUB_IN，优先级高于 Oracle Cloud 默认 REJECT）
INFO_JSON="$(/usr/local/bin/vps-hub info --json)"
PANEL_PORT="$(printf '%s' "$INFO_JSON" | sed -n 's/.*"panel_port": *"\([0-9]*\)".*/\1/p' | head -n1)"
SSH_PORT="$(printf '%s' "$INFO_JSON" | sed -n 's/.*"ssh_port": *\([0-9]*\).*/\1/p' | head -n1)"
[ -n "$SSH_PORT" ] || SSH_PORT=22

init_iptables_bin() {
  local bin="$1"
  command -v "$bin" >/dev/null 2>&1 || return 0
  "$bin" -D INPUT -j VPSHUB_IN 2>/dev/null || true
  "$bin" -F VPSHUB_IN 2>/dev/null || true
  "$bin" -X VPSHUB_IN 2>/dev/null || true

  "$bin" -N VPSHUB_IN
  "$bin" -A VPSHUB_IN -i lo -j ACCEPT
  "$bin" -A VPSHUB_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  "$bin" -A VPSHUB_IN -p tcp --dport "$SSH_PORT" -j ACCEPT
  "$bin" -A VPSHUB_IN -p tcp --dport 80 -j ACCEPT
  "$bin" -A VPSHUB_IN -p tcp --dport 443 -j ACCEPT
  "$bin" -A VPSHUB_IN -p udp --dport 443 -j ACCEPT
  if [ -n "$PANEL_PORT" ]; then
    "$bin" -A VPSHUB_IN -p tcp --dport "$PANEL_PORT" -j ACCEPT
  fi
  "$bin" -I INPUT 1 -j VPSHUB_IN
}

log "初始化 iptables/ip6tables 置顶链 VPSHUB_IN..."
init_iptables_bin iptables
init_iptables_bin ip6tables
if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save >/dev/null 2>&1 || true
fi

# 8. 校验配置并启动三大底座服务
/usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json
/usr/local/bin/caddy validate --config /etc/caddy/Caddyfile

systemctl daemon-reload
systemctl enable --now xray caddy vps-hub
systemctl restart vps-hub

log "全部底座服务已启动！运行 'vps-hub info' 可随时查看面板入口与状态。"
