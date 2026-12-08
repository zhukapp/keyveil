#!/usr/bin/env bash
# =============================================================================
# Keyveil — Turnkey Ubuntu/Debian VPS Bootstrap Installer
#
# Usage on a fresh Ubuntu 24.04 / 26.04 / Debian 12+ VPS (as root or via sudo):
#   curl -fsSL https://raw.githubusercontent.com/zhukapp/keyveil/main/deploy/vps/bootstrap-vps.sh | sudo KEYVEIL_DOMAIN=vault.yourdomain.com bash
# =============================================================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Error: run this script as root or via sudo." >&2
  exit 1
fi

INSTALL_DIR="${KEYVEIL_INSTALL_DIR:-/opt/keyveil}"
RAW_BASE="${KEYVEIL_RAW_BASE:-https://raw.githubusercontent.com/zhukapp/keyveil/main/deploy/vps}"
DOMAIN="${KEYVEIL_DOMAIN:-}"

if [[ -z "$DOMAIN" ]]; then
  if [[ -t 0 ]]; then
    read -r -p "Enter your Keyveil HTTPS domain (e.g. vault.yourdomain.com): " DOMAIN
  else
    echo "Error: KEYVEIL_DOMAIN is required when running non-interactively." >&2
    echo "Example: curl -fsSL ... | sudo KEYVEIL_DOMAIN=vault.yourdomain.com bash" >&2
    exit 1
  fi
fi

DOMAIN="$(echo "$DOMAIN" | tr '[:upper:]' '[:lower:]' | sed -E 's#^https?://##; s#/.*$##')"
if [[ -z "$DOMAIN" || ! "$DOMAIN" =~ ^[a-z0-9.-]+\.[a-z]{2,}$ ]]; then
  echo "Error: invalid domain '$DOMAIN'." >&2
  exit 1
fi

echo "==> [1/6] Installing system prerequisites, UFW, Fail2Ban, and unattended upgrades..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg openssl ufw fail2ban unattended-upgrades

echo "==> [2/6] Installing Docker Engine + Compose plugin (if needed)..."
if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  . /etc/os-release
  DOCKER_DISTRO="${ID}"
  curl -fsSL "https://download.docker.com/linux/${DOCKER_DISTRO}/gpg" | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
  echo \
    "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${DOCKER_DISTRO} ${VERSION_CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable --now docker
systemctl enable --now fail2ban

echo "==> [3/6] Hardening UFW firewall (SSH 22 + HTTPS/HTTP 80/443 only)..."
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH'
ufw allow 80/tcp comment 'Caddy ACME HTTP'
ufw allow 443/tcp comment 'Caddy HTTPS'
ufw allow 443/udp comment 'Caddy HTTP/3'
ufw --force enable

echo "==> [4/6] Preparing ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}/backups"
# Keep ${INSTALL_DIR} traversable (755) so Ubuntu 26.04 sudo-rs can resolve
# update.sh/backup.sh before elevating; .env (600) and backups/ (700) stay root-only.
chmod 755 "${INSTALL_DIR}"
chmod 700 "${INSTALL_DIR}/backups"

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

fetch_or_copy() {
  local filename="$1"
  local dest="${INSTALL_DIR}/${filename}"
  if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/${filename}" ]]; then
    cp "${SCRIPT_DIR}/${filename}" "$dest"
  else
    curl -fsSL "${RAW_BASE}/${filename}" -o "$dest"
  fi
}

fetch_or_copy "docker-compose.vps.yml"
mv "${INSTALL_DIR}/docker-compose.vps.yml" "${INSTALL_DIR}/docker-compose.yml"
fetch_or_copy "Caddyfile"
fetch_or_copy "update.sh"
fetch_or_copy "backup.sh"
chmod 755 "${INSTALL_DIR}/update.sh" "${INSTALL_DIR}/backup.sh"

echo "==> [5/6] Configuring .env and 256-bit KEYVEIL_MASTER_KEY..."
GENERATED_KEY=""
if [[ ! -f "${INSTALL_DIR}/.env" ]]; then
  GENERATED_KEY="v1:$(openssl rand -hex 32)"
  cat > "${INSTALL_DIR}/.env" <<EOF
KEYVEIL_DOMAIN=${DOMAIN}
KEYVEIL_MASTER_KEY=${GENERATED_KEY}
EOF
  chmod 600 "${INSTALL_DIR}/.env"
else
  chmod 600 "${INSTALL_DIR}/.env"
  echo "    Existing ${INSTALL_DIR}/.env preserved (not overwriting KEYVEIL_MASTER_KEY)."
fi

echo "==> [6/6] Pulling ghcr.io/zhukapp/keyveil:latest and starting stack..."
cd "${INSTALL_DIR}"
docker compose pull
docker compose up -d

echo "    Waiting for Keyveil container health..."
for _ in $(seq 1 30); do
  if docker inspect --format '{{.State.Health.Status}}' keyveil 2>/dev/null | grep -q "healthy"; then
    break
  fi
  sleep 1
done

echo ""
echo "============================================================================="
echo " Keyveil VPS Deployment Complete!"
echo "============================================================================="
echo " URL:           https://${DOMAIN}"
echo " Install Dir:   ${INSTALL_DIR}"
echo " Update Cmd:    sudo bash ${INSTALL_DIR}/update.sh"
echo " Backup Cmd:    sudo bash ${INSTALL_DIR}/backup.sh"
if [[ -n "$GENERATED_KEY" ]]; then
  echo ""
  echo " IMPORTANT — SAVE THIS MASTER KEY IN YOUR PASSWORD MANAGER NOW!"
  echo " Without it, encrypted backups in /data/keyveil.db cannot be decrypted:"
  echo ""
  echo "   KEYVEIL_MASTER_KEY=${GENERATED_KEY}"
fi
echo ""
echo " Next steps:"
echo "  1. Ensure DNS A record for ${DOMAIN} points to this VPS public IP."
echo "  2. Open https://${DOMAIN} to create your Admin account & Organization."
echo "  3. Mint an Operator Token (kvo_...) in Settings -> Operator Access Tokens"
echo "     to connect your Keyveil macOS Desktop App and Admin CLI."
echo "  4. Add nightly backup cron:"
echo "       (sudo crontab -l 2>/dev/null; echo '0 3 * * * ${INSTALL_DIR}/backup.sh') | sudo crontab -"
echo "============================================================================="
