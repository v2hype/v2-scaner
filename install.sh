#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/v2hype/v2-scaner.git"
APP_DIR="/opt/v2-scaner"
CFG_DIR="/etc/v2-scaner"
DATA_DIR="/var/lib/v2-scaner"

if [[ $EUID -ne 0 ]]; then
  echo "[ERROR] Please run as root (sudo)."
  exit 1
fi

echo ""
echo "=================================================="
echo "   v2-scaner Installer  ·  Created by SpeediT"
echo "=================================================="
echo ""

apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip git curl openssl >/dev/null

if [[ -d "${APP_DIR}/.git" ]]; then
  git -C "${APP_DIR}" pull --ff-only
else
  rm -rf "${APP_DIR}"
  git clone --depth 1 "${REPO_URL}" "${APP_DIR}"
fi

python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip -q
"${APP_DIR}/venv/bin/pip" install -q -r "${APP_DIR}/requirements.txt"
for sp in "${APP_DIR}"/venv/lib/python*/site-packages; do
  [[ -d "${sp}" ]] && echo "${APP_DIR}" > "${sp}/v2scaner.pth"
done

mkdir -p "${CFG_DIR}" "${DATA_DIR}"
cp -f "${APP_DIR}/scripts/v2-scaner" /usr/local/bin/v2-scaner
chmod +x /usr/local/bin/v2-scaner

read -rp "Web Panel Port [8448]: " WEB_PORT
WEB_PORT="${WEB_PORT:-8448}"
read -rp "Web Panel Username [admin]: " WEB_USER
WEB_USER="${WEB_USER:-admin}"
read -rsp "Web Panel Password [admin123]: " WEB_PASS; echo
WEB_PASS="${WEB_PASS:-admin123}"

echo ""
echo "SSL Mode:"
echo "  1) HTTP (No SSL)"
echo "  2) Self-Signed SSL for Server IP (HTTPS)"
echo "  3) Let's Encrypt SSL for Domain (HTTPS)"
read -rp "Choose [1-3, default 1]: " SSL_CHOICE
SSL_CHOICE="${SSL_CHOICE:-1}"

SSL_ENABLED="False"
SSL_DOMAIN=""
SSL_CERT=""
SSL_KEY=""
PUB_IP=$(curl -fsSL -m 3 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')

if [[ "${SSL_CHOICE}" == "2" ]]; then
  mkdir -p "${CFG_DIR}/ssl"
  openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
    -keyout "${CFG_DIR}/ssl/key.pem" \
    -out "${CFG_DIR}/ssl/cert.pem" \
    -subj "/CN=${PUB_IP}" \
    -addext "subjectAltName=IP:${PUB_IP}" >/dev/null 2>&1
  SSL_ENABLED="True"
  SSL_DOMAIN="${PUB_IP}"
  SSL_CERT="${CFG_DIR}/ssl/cert.pem"
  SSL_KEY="${CFG_DIR}/ssl/key.pem"
elif [[ "${SSL_CHOICE}" == "3" ]]; then
  read -rp "Enter domain: " SSL_DOMAIN
  apt-get install -y -qq certbot >/dev/null
  certbot certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email -d "${SSL_DOMAIN}"
  SSL_ENABLED="True"
  SSL_CERT="/etc/letsencrypt/live/${SSL_DOMAIN}/fullchain.pem"
  SSL_KEY="/etc/letsencrypt/live/${SSL_DOMAIN}/privkey.pem"
fi

"${APP_DIR}/venv/bin/python" -c "
import sys
sys.path.insert(0, '${APP_DIR}')
from pathlib import Path
from v2scaner.config import ScannerConfig, hash_password
from v2scaner.panels import detect_panels, ensure_xray_access_logging

ensure_xray_access_logging(restart_services=True)
cfg = ScannerConfig.load(Path('${CFG_DIR}/config.json'))
cfg.port = int('${WEB_PORT}')
cfg.username = '${WEB_USER}'
cfg.password_hash = hash_password('''${WEB_PASS}''')
cfg.ssl_enabled = (${SSL_ENABLED})
cfg.ssl_domain = '${SSL_DOMAIN}'
cfg.ssl_cert = '${SSL_CERT}'
cfg.ssl_key = '${SSL_KEY}'
found = detect_panels()
if found:
    cfg.panel_type = found[0].panel_type
    if found[0].url: cfg.panel_url = found[0].url
    if found[0].access_log: cfg.access_log_path = found[0].access_log
cfg.save(Path('${CFG_DIR}/config.json'))
"

cat >/etc/systemd/system/v2-scaner.service <<EOF
[Unit]
Description=v2-scaner VPN Traffic & Domain Scanner (SpeediT)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
Environment=PYTHONPATH=${APP_DIR}
ExecStart=${APP_DIR}/venv/bin/python -m v2scaner
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable v2-scaner >/dev/null
systemctl restart v2-scaner

PROTO="http"
[[ "${SSL_ENABLED}" == "True" ]] && PROTO="https"
HOST_OUT="${SSL_DOMAIN:-${PUB_IP}}"

echo ""
echo "=================================================="
echo " [OK] v2-scaner installed successfully!"
echo " Web Panel : ${PROTO}://${HOST_OUT}:${WEB_PORT}"
echo " Username  : ${WEB_USER}"
echo " CLI Menu  : v2-scaner"
echo "=================================================="
